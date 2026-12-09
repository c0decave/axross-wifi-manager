//! The command line: every action of the GUI (docs/DESIGN.md § 6.3),
//! parsed by hand (no argument crate: every option is in `--help`).

use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use axross_wifi_client::helper::{Helper, Job};
use axross_wifi_client::store::Store;
use axross_wifi_client::{CapsSource, caps_json, host_state, preview, read_caps};
use axross_wifi_core::caps::SystemCaps;
use axross_wifi_core::plan::{Level, Plan};
use axross_wifi_core::profile::{
    Action, Band, ChannelSel, ClientMode, DhcpServer, HostAccess, Ipv6Mode, Network, Policy, Profile, Radio,
    RadioMatch, Role, SecMode, Security, SubnetSel, Zone, ZoneKind, valid_id,
};
use axross_wifi_core::{firewall, report, suggest};

use crate::term;

pub const HELP: &str = "\
axross-wifi - several Wi-Fi networks at once on Linux

USAGE: axross-wifi <COMMAND> [ARGS] [OPTIONS]

Radios
  caps [--json] [-v] [--phy P] [--record F] [--replay F]
                          what every radio supports (--record: save what the
                          kernel said; it holds MAC addresses and SSIDs)
  scan PHY [--json] [--show-networks]
                          channel survey for planning (the helper; SSIDs only
                          with --show-networks, never stored)

Profiles (files in ~/.config/axross-wifi)
  profile list | show NAME | new NAME | rm NAME | path [NAME]
  profile check NAME [--json] [--replay F]   validate against the radios
  profile plan NAME [--configs] [--json] [--replay F]
                          what would be done (secrets redacted)
  radio add NAME ID (--phy P | --mac M | --usb V:P | --pci SLOT)
            [--band 2.4|5|6] [--channel N|auto] [--width 20|40|80|160]
            [--country CC] [--dfs] [--allow-uplink] [--force-session]
            [--release-from-iwd]
                          --allow-uplink: may take the card of the host's
                          uplink (its connection drops); --force-session:
                          even while it carries a remote session (SSH):
                          only with the keep-or-revert confirmation;
                          --release-from-iwd: may restart iwd without it
  radio rm NAME ID
  net list NAME
  net add NAME ID --role ap|station|mesh|ibss --radio R --ssid S --zone Z
          [--security open|owe|owe-transition|wpa2|wpa3|wpa2-wpa3|wep]
          [--secret SECRETNAME] [--hidden] [--isolate] [--subnet auto|none|CIDR]
          [--ipv6 off|slaac|slaac-dhcp|dhcp] [--dhcp dnsmasq|networkd|none]
          [--client dhcpcd|networkd|static|none] [--default-route]
          [--accept-broken-wep] [--bridge BR|IF | --no-bridge]
          [--server-domain DOMAIN]
                          --bridge: into a wired LAN (an existing bridge such
                          as br0, or an unaddressed port such as eth1): no own
                          subnet or DHCP; the network goes in an uplink zone;
                          --server-domain: an EAP station accepts only this
                          server name (domain_suffix_match)
  net set NAME ID [the same options]
  net rm NAME ID
  net up|down NAME ID      enable/disable a network (applied if NAME runs)
  zone add NAME ID [--uplink] [--if IFNAME]... [--host-access none|ssh|all]
  zone rm NAME ID
  policy list NAME
  policy add NAME FROM TO allow|nat|internet|deny
  policy rm NAME FROM TO
  routes suggest NAME [--apply ID] [--json] [--replay F]
  fw show [NAME] [--json]  the firewall (generated for NAME, or the running one)

Running (through the helper, after polkit)
  up NAME [--yes] [--no-confirm] [--timeout S]
                          bring the profile up; the whole change is reverted
                          (to the last kept state) unless you keep it in time
                          (--yes keeps it at once)
  down                    tear everything down, hand the cards back
  confirm ID              keep a pending change
  revert ID               revert a pending change now (to the last kept state)
  status [--json]
  log [--follow]
  autostart enable NAME | disable | status

Secrets (~/.config/axross-wifi/secrets.toml, 0600; never on the command line)
  secret set NAME [--file PATH]   value from the terminal (no echo), stdin, or a file
  secret list
  secret rm NAME

  help, version
";

struct Args {
    v: Vec<String>,
    i: usize,
}

impl Args {
    fn new(v: &[String]) -> Args {
        Args { v: v.to_vec(), i: 0 }
    }
    fn next(&mut self) -> Option<String> {
        let x = self.v.get(self.i).cloned();
        self.i += 1;
        x
    }
    fn positional(&mut self, what: &str) -> Result<String, String> {
        match self.next() {
            Some(x) if !x.starts_with("--") => Ok(x),
            _ => Err(format!("missing {what}")),
        }
    }
    fn value(&mut self, opt: &str) -> Result<String, String> {
        self.next().ok_or_else(|| format!("{opt} needs a value"))
    }
    fn rest(&mut self) -> Vec<String> {
        let r = self.v[self.i.min(self.v.len())..].to_vec();
        self.i = self.v.len();
        r
    }
}

fn out(s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(s.as_bytes());
}

fn store() -> Result<Store, String> {
    Store::user()
}

pub fn run(argv: &[String]) -> Result<ExitCode, String> {
    let mut a = Args::new(argv);
    let Some(cmd) = a.next() else {
        out(HELP);
        return Ok(ExitCode::from(2));
    };
    match cmd.as_str() {
        "caps" => caps(&a.rest()),
        "scan" => scan(&mut a),
        "profile" => profile(&mut a),
        "radio" => radio(&mut a),
        "net" => net(&mut a),
        "zone" => zone(&mut a),
        "policy" => policy(&mut a),
        "routes" => routes(&mut a),
        "fw" => fw(&mut a),
        "up" => up(&mut a),
        "down" => {
            no_more(&mut a)?;
            down()
        }
        "confirm" => confirm(&mut a),
        "revert" => revert(&mut a),
        "status" => status(&mut a),
        "log" => log(&mut a),
        "autostart" => autostart(&mut a),
        "secret" => secret(&mut a),
        "help" | "--help" | "-h" => {
            out(HELP);
            Ok(ExitCode::SUCCESS)
        }
        "version" | "--version" | "-V" => {
            out(&format!("axross-wifi {}\n", env!("CARGO_PKG_VERSION")));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown command {other:?}; see `axross-wifi help`")),
    }
}

fn caps_source(replay: &Option<String>) -> Result<CapsSource, String> {
    Ok(match replay {
        Some(path) => CapsSource::Replay(std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?),
        None => CapsSource::Kernel,
    })
}

fn load_caps(replay: &Option<String>) -> Result<SystemCaps, String> {
    read_caps(&caps_source(replay)?, false).map(|(c, _)| c).map_err(|e| e.to_string())
}

fn caps(args: &[String]) -> Result<ExitCode, String> {
    let (mut json, mut verbose, mut phy, mut record, mut replay) = (false, false, None, None, None);
    let mut a = Args::new(args);
    while let Some(o) = a.next() {
        match o.as_str() {
            "--json" => json = true,
            "-v" | "--verbose" => verbose = true,
            "--phy" => phy = Some(a.value("--phy")?),
            "--record" => record = Some(a.value("--record")?),
            "--replay" => replay = Some(a.value("--replay")?),
            other => return Err(format!("caps: unknown option {other:?}")),
        }
    }
    if record.is_some() && replay.is_some() {
        return Err("caps: --record and --replay exclude each other".into());
    }
    let (mut caps, recording) = read_caps(&caps_source(&replay)?, record.is_some()).map_err(|e| e.to_string())?;
    if let Some(name) = &phy {
        caps.phys.retain(|p| &p.name == name);
        if caps.phys.is_empty() {
            return Err(format!("caps: no radio named {name:?}"));
        }
    }
    if let (Some(path), Some(rec)) = (&record, recording) {
        let text = serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?;
        // it holds MAC addresses and SSIDs: for the user only
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("{path}: {e}"))?;
            // (an existing file keeps its mode with open(): set it)
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("{path}: {e}"))?;
            f.write_all((text + "\n").as_bytes()).map_err(|e| format!("{path}: {e}"))?;
        }
        eprintln!(
            "axross-wifi: recording written to {path} (it holds the radios' MAC addresses and the SSIDs of running interfaces)"
        );
    }
    out(&if json { caps_json(&caps) + "\n" } else { report::render(&caps, verbose) });
    Ok(ExitCode::SUCCESS)
}

fn helper() -> Result<Helper, String> {
    Helper::connect().map_err(|e| format!("{e} (is the helper installed? see docs/README-full.md)"))
}

fn finish(job: &Job) -> Result<(), String> {
    if job.state == "failed" {
        return Err(job.message.clone());
    }
    Ok(())
}

fn scan(a: &mut Args) -> Result<ExitCode, String> {
    let phy = a.positional("PHY")?;
    let (mut json, mut show) = (false, false);
    for o in a.rest() {
        match o.as_str() {
            "--json" => json = true,
            "--show-networks" => show = true,
            other => return Err(format!("scan: unknown option {other:?}")),
        }
    }
    let h = helper()?;
    let job = h.wait(h.scan(&phy, show)?, Duration::from_secs(60))?;
    finish(&job)?;
    let v = h.scan_result(job.id)?;
    if json {
        out(&format!("{}\n", serde_json::to_string_pretty(&v).unwrap_or_default()));
        return Ok(ExitCode::SUCCESS);
    }
    let s: axross_wifi_core::plan::Survey = serde_json::from_value(v["survey"].clone()).map_err(|e| e.to_string())?;
    out(&format!("Channel survey of {}\n  MHz   networks  strongest  busy  noise\n", s.phy));
    for c in &s.channels {
        out(&format!(
            "  {:<5} {:>8}  {:>9}  {:>4}  {:>5}\n",
            c.freq_mhz,
            c.networks,
            c.strongest_dbm.map(|d| format!("{d:.0} dBm")).unwrap_or_else(|| "-".into()),
            c.busy.map(|b| format!("{:.0}%", b * 100.0)).unwrap_or_else(|| "-".into()),
            c.noise_dbm.map(|n| n.to_string()).unwrap_or_else(|| "-".into()),
        ));
    }
    if let Some(r) = v["recommended"].as_array() {
        for x in r {
            out(&format!("recommended in {}: channel {}\n", x[0].as_str().unwrap_or(""), x[1]));
        }
    }
    for n in &s.networks {
        out(&format!(
            "  seen: {:?} on {} MHz {}\n",
            n.ssid,
            n.freq_mhz,
            n.signal_dbm.map(|d| format!("{d:.0} dBm")).unwrap_or_default()
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn print_diags(plan: &Plan) {
    for d in &plan.diags {
        let tag = match d.level {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Info => "note",
        };
        eprintln!("{tag}: {}: {}", d.subject, d.message);
    }
}

fn profile(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("profile command (list, show, new, rm, path, check, plan)")?;
    let st = store()?;
    match sub.as_str() {
        "list" => {
            for n in st.list() {
                out(&format!("{n}\n"));
            }
        }
        "show" => {
            let p = st.load(&a.positional("NAME")?)?;
            out(&p.to_toml());
        }
        "new" => {
            let name = a.positional("NAME")?;
            if st.list().contains(&name) {
                return Err(format!("the profile {name} exists"));
            }
            let mut p = Profile::new(&name);
            let path = st.save(&mut p)?;
            out(&format!("created {}\n", path.display()));
        }
        "rm" => st.remove(&a.positional("NAME")?)?,
        "path" => match a.next() {
            Some(n) => out(&format!("{}\n", st.profile_path(&n)?.display())),
            None => out(&format!("{}\n", st.root.display())),
        },
        "check" | "plan" => {
            let name = a.positional("NAME")?;
            let (mut json, mut configs, mut replay) = (false, false, None);
            while let Some(o) = a.next() {
                match o.as_str() {
                    "--json" => json = true,
                    "--configs" => configs = true,
                    "--replay" => replay = Some(a.value("--replay")?),
                    other => return Err(format!("profile {sub}: unknown option {other:?}")),
                }
            }
            let p = st.load(&name)?;
            let secrets = st.secrets()?;
            let caps = load_caps(&replay)?;
            let host = if replay.is_some() { axross_wifi_core::host::HostState::default() } else { host_state(&caps) };
            let plan = preview(&p, Some(&secrets), &caps, &host).redacted();
            if sub == "check" {
                if json {
                    out(&format!("{}\n", serde_json::to_string_pretty(&plan.diags).unwrap_or_default()));
                } else {
                    print_diags(&plan);
                    if !plan.has_errors() {
                        out(&format!("{name}: no errors\n"));
                    }
                }
            } else if json {
                out(&format!("{}\n", serde_json::to_string_pretty(&plan).unwrap_or_default()));
            } else {
                print_diags(&plan);
                out(&render_plan(&plan, configs));
            }
            return Ok(if plan.has_errors() { ExitCode::from(1) } else { ExitCode::SUCCESS });
        }
        other => return Err(format!("profile: unknown command {other:?}")),
    }
    Ok(ExitCode::SUCCESS)
}

fn render_plan(p: &Plan, configs: bool) -> String {
    let mut s = format!("Plan for {}\n", p.profile);
    for r in &p.radios {
        s.push_str(&format!("radio {} = {}", r.id, r.phy_name));
        if let Some(c) = &r.channel {
            s.push_str(&format!(
                ", channel {} ({} MHz, {} MHz wide{})",
                c.number,
                c.freq_mhz,
                c.width_mhz,
                if c.dfs { ", DFS" } else { "" }
            ));
        }
        s.push('\n');
        for t in &r.takeovers {
            s.push_str(&format!("  take {} over from {}\n", t.ifname, t.manager.label()));
        }
        for n in &r.park {
            s.push_str(&format!("  park {n} (down while in use)\n"));
        }
    }
    for n in &p.networks {
        s.push_str(&format!("network {} ({}) in zone {}: {}\n", n.id, n.role.label(), n.zone, n.ifaces.join(", ")));
        for (i, sn, gw) in &n.v4 {
            s.push_str(&format!("  {i}: {sn}, router {gw}\n"));
        }
        for (i, sn) in &n.v6 {
            s.push_str(&format!("  {i}: {sn}\n"));
        }
    }
    for u in &p.units {
        s.push_str(&format!("run {} ({})\n", u.id, u.kind.program()));
        if configs {
            for f in &u.files {
                s.push_str(&format!("  --- {}\n", f.name));
                for l in f.content.lines() {
                    s.push_str(&format!("  {l}\n"));
                }
            }
        }
    }
    for j in &p.joins {
        s.push_str(&format!("join {:?} {:?} on {} with {} MHz\n", j.kind, j.id, j.ifname, j.freq_mhz));
    }
    for r in &p.routes {
        s.push_str(&format!("route table {}: default via {} ({:?})\n", r.table, r.dev, r.gateway));
    }
    for r in &p.rules {
        s.push_str(&format!(
            "rule {}: from {} lookup {}{}\n",
            r.priority,
            r.src,
            r.table,
            r.suppress_prefixlen.map(|x| format!(" suppress_prefixlength {x}")).unwrap_or_default()
        ));
    }
    for x in &p.sysctls {
        s.push_str(&format!("sysctl {} = {}\n", x.key.replace('/', "."), x.value));
    }
    if configs {
        s.push_str(&firewall::render(&p.nft));
    }
    s
}

fn edit(name: &str, f: impl FnOnce(&mut Profile) -> Result<(), String>) -> Result<ExitCode, String> {
    let st = store()?;
    let mut p = st.load(name)?;
    f(&mut p)?;
    st.save(&mut p)?;
    Ok(ExitCode::SUCCESS)
}

fn need_id(id: &str) -> Result<(), String> {
    if valid_id(id) { Ok(()) } else { Err(format!("{id:?}: ids are lower-case letters, digits and '-'")) }
}

fn radio(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("radio command (add, rm)")?;
    let name = a.positional("NAME")?;
    let id = a.positional("ID")?;
    match sub.as_str() {
        "add" => {
            need_id(&id)?;
            let mut r = Radio {
                id: id.clone(),
                matcher: RadioMatch::default(),
                band: Band::G2,
                channel: ChannelSel::Auto,
                width: 20,
                country: None,
                dfs: false,
                allow_uplink_takeover: false,
                force_session_takeover: false,
                release_from_iwd: false,
            };
            while let Some(o) = a.next() {
                match o.as_str() {
                    "--phy" => r.matcher.phy = Some(a.value(&o)?),
                    "--mac" => r.matcher.mac = Some(a.value(&o)?.parse()?),
                    "--usb" => r.matcher.usb = Some(a.value(&o)?),
                    "--pci" => r.matcher.pci = Some(a.value(&o)?),
                    "--band" => {
                        r.band = match a.value(&o)?.as_str() {
                            "2.4" | "2" => Band::G2,
                            "5" => Band::G5,
                            "6" => Band::G6,
                            b => return Err(format!("band {b}: 2.4, 5 or 6")),
                        }
                    }
                    "--channel" => {
                        let v = a.value(&o)?;
                        r.channel = if v == "auto" {
                            ChannelSel::Auto
                        } else {
                            ChannelSel::Fixed(v.parse().map_err(|_| "a channel number or auto")?)
                        };
                    }
                    "--width" => r.width = a.value(&o)?.parse().map_err(|_| "a width in MHz")?,
                    "--country" => r.country = Some(a.value(&o)?.to_ascii_uppercase()),
                    "--dfs" => r.dfs = true,
                    "--allow-uplink" => {
                        eprintln!(
                            "warning: {id} may take the card of the host's uplink; the connection through it drops while the card is ours"
                        );
                        r.allow_uplink_takeover = true
                    }
                    "--force-session" => {
                        eprintln!(
                            "warning: {id} may take a card that carries a remote session (SSH): it drops; only `up` with the keep-or-revert confirmation brings the card back if you cannot answer"
                        );
                        r.force_session_takeover = true
                    }
                    "--release-from-iwd" => r.release_from_iwd = true,
                    other => return Err(format!("radio add: unknown option {other:?}")),
                }
            }
            edit(&name, |p| {
                if p.radio(&id).is_some() {
                    return Err(format!("there is a radio {id}"));
                }
                p.radios.push(r);
                Ok(())
            })
        }
        "rm" => edit(&name, |p| {
            if p.networks.iter().any(|n| n.radio == id) {
                return Err(format!("networks use radio {id}: remove them first"));
            }
            let before = p.radios.len();
            p.radios.retain(|r| r.id != id);
            if p.radios.len() == before { Err(format!("no radio {id}")) } else { Ok(()) }
        }),
        other => Err(format!("radio: unknown command {other:?}")),
    }
}

fn parse_security(s: &str) -> Result<SecMode, String> {
    Ok(match s {
        "open" => SecMode::Open,
        "owe" => SecMode::Owe,
        "owe-transition" => SecMode::OweTransition,
        "wpa2" => SecMode::Wpa2,
        "wpa3" => SecMode::Wpa3,
        "wpa2-wpa3" => SecMode::Wpa2Wpa3,
        "wpa2-enterprise" => SecMode::Wpa2Enterprise,
        "wpa3-enterprise" => SecMode::Wpa3Enterprise,
        "wep" => SecMode::Wep,
        o => {
            return Err(format!(
                "security {o:?}: open, owe, owe-transition, wpa2, wpa3, wpa2-wpa3, wpa2-enterprise, wpa3-enterprise, wep"
            ));
        }
    })
}

/// Network options shared by `net add` and `net set`.
fn net_options(a: &mut Args, n: &mut Network) -> Result<(), String> {
    while let Some(o) = a.next() {
        match o.as_str() {
            "--role" => {
                n.role = match a.value(&o)?.as_str() {
                    "ap" => Role::Ap,
                    "station" => Role::Station,
                    "mesh" => Role::Mesh,
                    "ibss" => Role::Ibss,
                    r => return Err(format!("role {r:?}: ap, station, mesh, ibss")),
                }
            }
            "--radio" => n.radio = a.value(&o)?,
            "--ssid" => n.ssid = a.value(&o)?,
            "--zone" => n.zone = a.value(&o)?,
            "--security" => n.security.mode = parse_security(&a.value(&o)?)?,
            "--secret" => n.security.secret = Some(a.value(&o)?),
            "--hidden" => n.hidden = true,
            "--visible" => n.hidden = false,
            "--isolate" => n.isolate_clients = true,
            "--no-isolate" => n.isolate_clients = false,
            "--accept-broken-wep" => n.security.accept_broken_wep = true,
            "--subnet" => {
                let v = a.value(&o)?;
                n.ipv4 = match v.as_str() {
                    "auto" => SubnetSel::Auto,
                    "none" => SubnetSel::None,
                    c => SubnetSel::Fixed(c.parse()?),
                };
            }
            "--ipv6" => {
                n.ipv6 = match a.value(&o)?.as_str() {
                    "off" => Ipv6Mode::Off,
                    "slaac" => Ipv6Mode::Slaac,
                    "slaac-dhcp" => Ipv6Mode::SlaacDhcp,
                    "dhcp" => Ipv6Mode::Dhcp,
                    m => return Err(format!("ipv6 {m:?}: off, slaac, slaac-dhcp, dhcp")),
                }
            }
            "--dhcp" => {
                n.dhcp = match a.value(&o)?.as_str() {
                    "dnsmasq" => DhcpServer::Dnsmasq,
                    "networkd" => DhcpServer::Networkd,
                    "none" => DhcpServer::None,
                    m => return Err(format!("dhcp {m:?}: dnsmasq, networkd, none")),
                }
            }
            "--client" => {
                n.client = match a.value(&o)?.as_str() {
                    "dhcpcd" => ClientMode::Dhcpcd,
                    "networkd" => ClientMode::Networkd,
                    "static" => ClientMode::Static,
                    "none" => ClientMode::None,
                    m => return Err(format!("client {m:?}: dhcpcd, networkd, static, none")),
                }
            }
            "--default-route" => n.default_route = true,
            "--bridge" => n.bridge = Some(a.value(&o)?),
            "--no-bridge" => n.bridge = None,
            "--server-domain" => {
                let d = a.value(&o)?;
                match n.security.eap.as_mut() {
                    Some(e) => e.server_domain = Some(d),
                    None => {
                        return Err(
                            "--server-domain: this network has no EAP settings yet (security.eap in the profile file)"
                                .into(),
                        );
                    }
                }
            }
            "--no-dns" => n.dns = false,
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(())
}

fn net(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("net command (list, add, set, rm, up, down)")?;
    let name = a.positional("NAME")?;
    if sub == "list" {
        let p = store()?.load(&name)?;
        for n in &p.networks {
            out(&format!(
                "{:<16} {:<8} radio {:<6} zone {:<10} {:<28} {}{}\n",
                n.id,
                format!("{:?}", n.role).to_lowercase(),
                n.radio,
                n.zone,
                n.security.mode.label(),
                n.ssid,
                if n.enabled { "" } else { " (disabled)" }
            ));
        }
        return Ok(ExitCode::SUCCESS);
    }
    let id = a.positional("ID")?;
    match sub.as_str() {
        "add" => {
            need_id(&id)?;
            let mut n = Network::new(&id, Role::Ap, "", "", "");
            n.security = Security::open();
            net_options(a, &mut n)?;
            if n.role == Role::Station {
                n.ipv4 = SubnetSel::None;
                n.dhcp = DhcpServer::None;
                n.ipv6 = Ipv6Mode::Off;
            }
            if n.radio.is_empty() || n.ssid.is_empty() || n.zone.is_empty() {
                return Err("net add needs --radio, --ssid and --zone".into());
            }
            edit(&name, |p| {
                if p.network(&id).is_some() {
                    return Err(format!("there is a network {id}"));
                }
                p.networks.push(n);
                Ok(())
            })
        }
        "set" => {
            let st = store()?;
            let mut p = st.load(&name)?;
            let n = p.networks.iter_mut().find(|n| n.id == id).ok_or_else(|| format!("no network {id}"))?;
            net_options(a, n)?;
            st.save(&mut p)?;
            Ok(ExitCode::SUCCESS)
        }
        "rm" => edit(&name, |p| {
            let before = p.networks.len();
            p.networks.retain(|n| n.id != id);
            p.layout.remove(&format!("network:{id}"));
            if p.networks.len() == before { Err(format!("no network {id}")) } else { Ok(()) }
        }),
        "up" | "down" => {
            let on = sub == "up";
            let _ = edit(&name, |p| {
                let n = p.networks.iter_mut().find(|n| n.id == id).ok_or_else(|| format!("no network {id}"))?;
                n.enabled = on;
                Ok(())
            })?;
            // applied at once when this profile runs
            if let Ok(h) = Helper::connect()
                && let Ok(st) = h.status()
                && st["profile"].as_str() == Some(name.as_str())
            {
                let mut up_args = Args::new(std::slice::from_ref(&name));
                return up(&mut up_args);
            }
            out(&format!(
                "{id} {}abled in {name} (applied when {name} is brought up)\n",
                if on { "en" } else { "dis" }
            ));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("net: unknown command {other:?}")),
    }
}

fn zone(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("zone command (add, rm)")?;
    let name = a.positional("NAME")?;
    let id = a.positional("ID")?;
    match sub.as_str() {
        "add" => {
            need_id(&id)?;
            let mut z = Zone {
                id: id.clone(),
                kind: ZoneKind::Internal,
                interfaces: Vec::new(),
                host_access: HostAccess::None,
            };
            while let Some(o) = a.next() {
                match o.as_str() {
                    "--uplink" => z.kind = ZoneKind::Uplink,
                    "--if" => z.interfaces.push(a.value(&o)?),
                    "--host-access" => {
                        z.host_access = match a.value(&o)?.as_str() {
                            "none" => HostAccess::None,
                            "ssh" => HostAccess::Ssh,
                            "all" => HostAccess::All,
                            v => return Err(format!("host access {v:?}: none, ssh, all")),
                        }
                    }
                    other => return Err(format!("zone add: unknown option {other:?}")),
                }
            }
            edit(&name, |p| {
                if p.zone(&id).is_some() {
                    return Err(format!("there is a zone {id}"));
                }
                p.zones.push(z);
                Ok(())
            })
        }
        "rm" => edit(&name, |p| {
            if p.networks.iter().any(|n| n.zone == id) {
                return Err(format!("networks are in zone {id}: move them first"));
            }
            p.zones.retain(|z| z.id != id);
            p.policies.retain(|x| x.from != id && x.to != id);
            Ok(())
        }),
        other => Err(format!("zone: unknown command {other:?}")),
    }
}

fn parse_action(s: &str) -> Result<Action, String> {
    Ok(match s {
        "allow" => Action::Allow,
        "nat" => Action::Nat,
        "internet" => Action::Internet,
        "deny" => Action::Deny,
        o => return Err(format!("action {o:?}: allow, nat, internet, deny")),
    })
}

fn policy(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("policy command (list, add, rm)")?;
    let name = a.positional("NAME")?;
    match sub.as_str() {
        "list" => {
            let p = store()?.load(&name)?;
            for x in &p.policies {
                out(&format!("{} -> {}: {}\n", x.from, x.to, x.action.label()));
            }
            Ok(ExitCode::SUCCESS)
        }
        "add" => {
            let (from, to) = (a.positional("FROM")?, a.positional("TO")?);
            let action = parse_action(&a.positional("ACTION")?)?;
            edit(&name, |p| {
                if p.policies.iter().any(|x| x.from == from && x.to == to) {
                    return Err(format!("there is a policy {from} -> {to}"));
                }
                p.policies.push(Policy { from, to, action });
                Ok(())
            })
        }
        "rm" => {
            let (from, to) = (a.positional("FROM")?, a.positional("TO")?);
            edit(&name, |p| {
                let before = p.policies.len();
                p.policies.retain(|x| !(x.from == from && x.to == to));
                if p.policies.len() == before { Err(format!("no policy {from} -> {to}")) } else { Ok(()) }
            })
        }
        other => Err(format!("policy: unknown command {other:?}")),
    }
}

fn routes(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("routes command (suggest)")?;
    if sub != "suggest" {
        return Err(format!("routes: unknown command {sub:?}"));
    }
    let name = a.positional("NAME")?;
    let (mut json, mut apply, mut replay) = (false, None, None);
    while let Some(o) = a.next() {
        match o.as_str() {
            "--json" => json = true,
            "--apply" => apply = Some(a.value(&o)?),
            "--replay" => replay = Some(a.value(&o)?),
            other => return Err(format!("routes suggest: unknown option {other:?}")),
        }
    }
    let st = store()?;
    let p = st.load(&name)?;
    let caps = load_caps(&replay)?;
    let host = if replay.is_some() { axross_wifi_core::host::HostState::default() } else { host_state(&caps) };
    let plan = preview(&p, Some(&st.secrets()?), &caps, &host);
    let sugg = suggest::suggest(&p, &plan, &host);
    if let Some(id) = apply {
        let s = sugg.iter().find(|s| s.id == id).ok_or_else(|| format!("no suggestion {id}"))?;
        let mut np = suggest::apply(&p, &s.change)?;
        st.save(&mut np)?;
        out(&format!("applied to the profile {name}: {}\n", s.title));
        return Ok(ExitCode::SUCCESS);
    }
    if json {
        out(&format!("{}\n", serde_json::to_string_pretty(&sugg).unwrap_or_default()));
    } else if sugg.is_empty() {
        out("No suggestions.\n");
    } else {
        for s in &sugg {
            out(&format!("[{}] {}\n    {}\n", s.id, s.title, s.explanation));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn fw(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("fw command (show)")?;
    if sub != "show" {
        return Err(format!("fw: unknown command {sub:?}"));
    }
    let mut name = None;
    let mut json = false;
    while let Some(o) = a.next() {
        match o.as_str() {
            "--json" => json = true,
            n if !n.starts_with('-') => name = Some(n.to_string()),
            other => return Err(format!("fw show: unknown option {other:?}")),
        }
    }
    let nft = match name {
        Some(n) => {
            let st = store()?;
            let p = st.load(&n)?;
            let caps = load_caps(&None)?;
            let host = host_state(&caps);
            preview(&p, None, &caps, &host).nft
        }
        // what runs, as the helper applied it
        None => {
            let st = helper()?.status()?;
            if st["profile"].is_null() || st["firewall"].is_null() {
                return Err("nothing runs; give a profile name to see its firewall".into());
            }
            st["firewall"].clone()
        }
    };
    if json {
        out(&format!("{}\n", serde_json::to_string_pretty(&nft).unwrap_or_default()));
    } else {
        out(&firewall::render(&nft));
    }
    Ok(ExitCode::SUCCESS)
}

fn up(a: &mut Args) -> Result<ExitCode, String> {
    let name = a.positional("NAME")?;
    let (mut yes, mut confirm, mut timeout) = (false, true, 600u64);
    while let Some(o) = a.next() {
        match o.as_str() {
            "--yes" | "-y" => yes = true,
            "--no-confirm" => confirm = false,
            "--timeout" => timeout = a.value(&o)?.parse().map_err(|_| "--timeout SECONDS")?,
            other => return Err(format!("up: unknown option {other:?}")),
        }
    }
    let st = store()?;
    let mut p = st.load(&name)?;
    let secrets = st.secrets()?;
    // check here first: the helper checks again, but errors are cheaper now
    if let Ok(caps) = load_caps(&None) {
        let host = host_state(&caps);
        let mut plan = preview(&p, Some(&secrets), &caps, &host);
        // iwd cannot let go of a card while it runs: ask before the helper
        // restarts it without the card (undone on stop and on revert)
        let iwd: Vec<String> = plan
            .errors()
            .filter(|d| d.message.starts_with("iwd manages"))
            .filter_map(|d| d.subject.strip_prefix("radio:").map(str::to_string))
            .collect();
        if !iwd.is_empty()
            && term::ask(&format!(
                "iwd manages {}: restart iwd without these cards while {name} runs (its other connections drop for a moment)? [y/N] ",
                iwd.join(", ")
            ))
        {
            for r in p.radios.iter_mut().filter(|r| iwd.contains(&r.id)) {
                r.release_from_iwd = true;
            }
            st.save(&mut p)?;
            plan = preview(&p, Some(&secrets), &caps, &host);
        }
        print_diags(&plan);
        if plan.has_errors() {
            return Ok(ExitCode::from(1));
        }
        if yes && !plan.session_risk.is_empty() {
            return Err(format!(
                "{name} takes {} (the uplink or a remote session): --yes cannot keep such a change, because it would be kept before anyone can tell whether the connection survived. Run `axross-wifi up {name}` and answer the question once you see it still works",
                plan.session_risk.join(", ")
            ));
        }
    }
    let h = helper()?;
    let job = h.wait(h.apply(&p, &secrets, confirm)?, Duration::from_secs(timeout))?;
    finish(&job)?;
    out(&format!("{name} is up\n"));
    if let Some(id) = job.confirm_id {
        let st = h.status().ok();
        let risk: Vec<String> = st
            .as_ref()
            .and_then(|s| s["pending_confirmation"]["session_risk"].as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        // a change that takes the uplink or a session's card is never kept
        // at once: the question has to come through that very session
        if !risk.is_empty() {
            if yes {
                eprintln!("axross-wifi: --yes does not keep a change that takes {}: asking instead", risk.join(", "));
            }
            eprintln!(
                "axross-wifi: {} taken; if your connection went with it, nothing needs doing: it comes back by itself",
                risk.join(", ")
            );
            std::thread::sleep(Duration::from_millis(axross_wifi_client::helper::RISK_CONFIRM_AFTER_MS));
        }
        let secs = h
            .status()
            .ok()
            .and_then(|s| s["pending_confirmation"]["seconds_left"].as_u64())
            .unwrap_or(p.settings.confirm_seconds.clamp(10, 300) as u64);
        // a change that takes your session's card: a word from the question,
        // not a key that could have been pressed before
        let keep = if risk.is_empty() {
            yes || term::ask(&format!(
                "Keep these changes? Everything goes back to the last confirmed state in {secs} s otherwise [y/N] "
            ))
        } else {
            term::answer(&format!(
                "Keep these changes? Type keep and Enter; everything goes back to the last confirmed state in {secs} s otherwise: "
            ))
            .is_some_and(|a| a == "keep")
        };
        if keep {
            let j = h.wait(h.confirm(&id)?, Duration::from_secs(30))?;
            finish(&j)?;
            out("kept\n");
        } else {
            let j = h.wait(h.revert(&id)?, Duration::from_secs(120))?;
            finish(&j)?;
            out("reverted: back to the last confirmed state\n");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn down() -> Result<ExitCode, String> {
    let h = helper()?;
    finish(&h.wait(h.stop()?, Duration::from_secs(120))?)?;
    out("stopped; the cards are handed back\n");
    Ok(ExitCode::SUCCESS)
}

fn confirm(a: &mut Args) -> Result<ExitCode, String> {
    let id = a.positional("ID")?;
    let h = helper()?;
    finish(&h.wait(h.confirm(&id)?, Duration::from_secs(30))?)?;
    out("kept\n");
    Ok(ExitCode::SUCCESS)
}

fn revert(a: &mut Args) -> Result<ExitCode, String> {
    let id = a.positional("ID")?;
    no_more(a)?;
    let h = helper()?;
    finish(&h.wait(h.revert(&id)?, Duration::from_secs(120))?)?;
    out("reverted\n");
    Ok(ExitCode::SUCCESS)
}

fn status(a: &mut Args) -> Result<ExitCode, String> {
    let mut json = false;
    for x in a.rest() {
        match x.as_str() {
            "--json" => json = true,
            other => return Err(format!("status: unknown option {other:?}")),
        }
    }
    let st = match helper()?.status() {
        Ok(s) => s,
        Err(e) if e == axross_wifi_client::helper::NOT_RUNNING => {
            out(if json {
                "{\"profile\": null, \"helper\": \"not running\"}\n"
            } else {
                "the helper is not running: nothing runs\n"
            });
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => return Err(e),
    };
    if json {
        out(&format!("{}\n", serde_json::to_string_pretty(&st).unwrap_or_default()));
        return Ok(ExitCode::SUCCESS);
    }
    out(&format!("helper {}\n", st["version"].as_str().unwrap_or("?")));
    match st["profile"].as_str() {
        None => out("nothing runs\n"),
        Some(p) => {
            out(&format!("profile {p}\n"));
            for u in st["units"].as_array().cloned().unwrap_or_default() {
                out(&format!(
                    "  {:<22} {}{}\n",
                    u["id"].as_str().unwrap_or(""),
                    if u["running"].as_bool() == Some(true) { "running" } else { "stopped" },
                    if u["failed"].as_bool() == Some(true) { " (failed: see `axross-wifi log`)" } else { "" }
                ));
            }
            for n in st["networks"].as_array().cloned().unwrap_or_default() {
                out(&format!(
                    "  network {} on {}\n",
                    n["id"].as_str().unwrap_or(""),
                    n["ifaces"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
                        .unwrap_or_default()
                ));
            }
        }
    }
    if let Some(pc) = st["pending_confirmation"].as_object() {
        out(&format!(
            "pending change {} is reverted in {} s unless confirmed\n",
            pc["id"].as_str().unwrap_or(""),
            pc["seconds_left"]
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn log(a: &mut Args) -> Result<ExitCode, String> {
    let mut follow = false;
    for x in a.rest() {
        match x.as_str() {
            "--follow" | "-f" => follow = true,
            other => return Err(format!("log: unknown option {other:?}")),
        }
    }
    let h = helper()?;
    let mut since = 0;
    loop {
        let (next, lines) = h.logs(since)?;
        for l in lines {
            out(&format!("{l}\n"));
        }
        since = next;
        if !follow {
            return Ok(ExitCode::SUCCESS);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn autostart(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("autostart command (enable, disable, status)")?;
    match sub.as_str() {
        "enable" => {
            let name = a.positional("NAME")?;
            let st = store()?;
            let p = st.load(&name)?;
            let s = st.secrets()?;
            let h = helper()?;
            finish(&h.wait(h.autostart(Some((&p, &s)))?, Duration::from_secs(60))?)?;
            out(&format!("{name} comes up at every boot (its secrets are stored for root in /var/lib/axross-wifi)\n"));
        }
        "disable" => {
            let h = helper()?;
            finish(&h.wait(h.autostart(None)?, Duration::from_secs(60))?)?;
            out("no profile comes up at boot\n");
        }
        "status" => {
            let on = std::path::Path::new("/var/lib/axross-wifi/autostart.toml").exists()
                || std::process::Command::new("systemctl")
                    .args(["is-enabled", "--quiet", "axross-wifi-autostart.service"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
            out(if on { "autostart: enabled\n" } else { "autostart: disabled\n" });
        }
        other => return Err(format!("autostart: unknown command {other:?}")),
    }
    Ok(ExitCode::SUCCESS)
}

/// The most a secret may hold (a PEM certificate chain fits).
const SECRET_MAX: u64 = 64 * 1024;

fn read_capped(r: impl std::io::Read, what: &str) -> Result<String, String> {
    let mut v = Vec::new();
    r.take(SECRET_MAX + 1).read_to_end(&mut v).map_err(|e| format!("{what}: {e}"))?;
    if v.len() as u64 > SECRET_MAX {
        return Err(format!("{what}: more than {} KiB", SECRET_MAX / 1024));
    }
    String::from_utf8(v).map_err(|_| format!("{what}: not UTF-8 text"))
}

fn secret(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional("secret command (set, list, rm)")?;
    let st = store()?;
    match sub.as_str() {
        "list" => {
            no_more(a)?;
            for k in st.secrets()?.0.keys() {
                out(&format!("{k}\n"));
            }
        }
        "rm" => {
            let name = a.positional("NAME")?;
            no_more(a)?;
            if !st.remove_secret(&name)? {
                return Err(format!("no secret {name}"));
            }
        }
        "set" => {
            let name = a.positional("NAME")?;
            need_id(&name)?;
            let mut file = None;
            while let Some(o) = a.next() {
                match o.as_str() {
                    "--file" => file = Some(a.value(&o)?),
                    other => return Err(format!("secret set: unknown option {other:?}")),
                }
            }
            // one line (a passphrase): its final newline is not part of
            // it; many lines (a PEM file): kept as they are
            let one_line = |v: String| {
                if v.matches('\n').count() <= 1 { v.trim_end_matches(['\n', '\r']).to_string() } else { v }
            };
            let value = match file {
                Some(f) => one_line(read_capped(std::fs::File::open(&f).map_err(|e| format!("{f}: {e}"))?, &f)?),
                None if term::is_tty() => {
                    let v = term::read_hidden(&format!("{name}: "))?;
                    let again = term::read_hidden("again: ")?;
                    if v != again {
                        return Err("the two entries differ".into());
                    }
                    v
                }
                // all of stdin (a PEM file has many lines); one final newline
                // is not part of a passphrase
                None => one_line(read_capped(std::io::stdin().lock(), "stdin")?),
            };
            if value.is_empty() {
                return Err("empty secret".into());
            }
            st.set_secret(&name, &value)?;
            eprintln!("axross-wifi: {name} stored in {}", st.secrets_where());
        }
        other => return Err(format!("secret: unknown command {other:?}")),
    }
    Ok(ExitCode::SUCCESS)
}

/// No arguments left (a typo is an error, not ignored).
fn no_more(a: &mut Args) -> Result<(), String> {
    match a.next() {
        None => Ok(()),
        Some(x) => Err(format!("unknown option {x:?}")),
    }
}
