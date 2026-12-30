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
use axross_wifi_core::{firewall, report, suggest, t};

use crate::term;

/// A section of `--help`: its title and its entries (the syntax as typed, what it does).
type HelpSection<'a> = (String, Vec<(&'a str, Option<String>)>);

/// The `--help` text in the language in use: the descriptions come from the catalog, the syntax
/// column is what you type, in every language.
pub fn help() -> String {
    use std::fmt::Write as _;
    let same_options = t!("cli.help.same_options");
    let net_set = format!("net set NAME ID {same_options}");
    let sections: Vec<HelpSection> = vec![
        (
            t!("cli.help.sec.radios"),
            vec![
                ("caps [--json] [-v] [--phy P] [--record F] [--replay F]", Some(t!("cli.help.caps"))),
                ("scan PHY [--json] [--show-networks]", Some(t!("cli.help.scan"))),
            ],
        ),
        (
            t!("cli.help.sec.profiles"),
            vec![
                ("profile list | show NAME | new NAME | rm NAME | path [NAME]", None),
                ("profile check NAME [--json] [--replay F]", Some(t!("cli.help.profile_check"))),
                ("profile plan NAME [--configs] [--json] [--replay F]", Some(t!("cli.help.profile_plan"))),
                (
                    "radio add NAME ID (--phy P | --mac M | --usb V:P | --pci SLOT)\n[--band 2.4|5|6] [--channel N|auto] [--width 20|40|80|160]\n[--country CC] [--dfs] [--allow-uplink] [--force-session]\n[--release-from-iwd]",
                    Some(t!("cli.help.radio_add")),
                ),
                ("radio rm NAME ID", None),
                ("net list NAME", None),
                (
                    "net add NAME ID --role ap|station|mesh|ibss --radio R --ssid S --zone Z\n[--security open|owe|owe-transition|wpa2|wpa3|wpa2-wpa3|wep]\n[--secret SECRETNAME] [--hidden] [--isolate] [--subnet auto|none|CIDR]\n[--ipv6 off|slaac|slaac-dhcp|dhcp] [--dhcp dnsmasq|networkd|none]\n[--client dhcpcd|networkd|static|none] [--default-route]\n[--accept-broken-wep] [--bridge BR|IF | --no-bridge]\n[--server-domain DOMAIN]",
                    Some(t!("cli.help.net_add")),
                ),
                (&net_set, None),
                ("net rm NAME ID", None),
                ("net up|down NAME ID", Some(t!("cli.help.net_updown"))),
                ("zone add NAME ID [--uplink] [--if IFNAME]... [--host-access none|ssh|all]", None),
                ("zone rm NAME ID", None),
                ("policy list NAME", None),
                ("policy add NAME FROM TO allow|nat|internet|deny", None),
                ("policy rm NAME FROM TO", None),
                ("routes suggest NAME [--apply ID] [--json] [--replay F]", None),
                ("fw show [NAME] [--json]", Some(t!("cli.help.fw_show"))),
            ],
        ),
        (
            t!("cli.help.sec.running"),
            vec![
                ("up NAME [--yes] [--no-confirm] [--timeout S]", Some(t!("cli.help.up"))),
                ("down", Some(t!("cli.help.down"))),
                ("confirm ID", Some(t!("cli.help.confirm"))),
                ("revert ID", Some(t!("cli.help.revert"))),
                ("status [--json]", None),
                ("log [--follow]", None),
                ("autostart enable NAME | disable | status", None),
            ],
        ),
        (
            t!("cli.help.sec.secrets"),
            vec![
                ("secret set NAME [--file PATH]", Some(t!("cli.help.secret_set"))),
                ("secret list", None),
                ("secret rm NAME", None),
            ],
        ),
        (
            t!("cli.help.sec.general"),
            vec![("--lang de|en|pl|es", Some(t!("cli.help.lang"))), ("help, version, --self-test", None)],
        ),
    ];
    let mut out = format!("{}\n\n{}\n", t!("cli.help.title"), t!("cli.help.usage"));
    for (title, entries) in sections {
        let _ = write!(out, "\n{title}\n");
        for (syntax, key) in entries {
            let mut lines = syntax.lines();
            let first = lines.next().unwrap_or("");
            let _ = write!(out, "  {first}");
            let multi = syntax.contains('\n');
            let mut rest: Vec<&str> = lines.collect();
            let desc = key;
            let desc_lines: Vec<String> = desc.map(|d| d.lines().map(str::to_string).collect()).unwrap_or_default();
            if !multi && first.len() + 2 <= 24 && !desc_lines.is_empty() {
                let _ = writeln!(out, "{:pad$}{}", "", desc_lines[0], pad = 24 - first.len() - 2 + 2);
                for l in &desc_lines[1..] {
                    let _ = writeln!(out, "{:26}{l}", "");
                }
                continue;
            }
            out.push('\n');
            for l in rest.drain(..) {
                let _ = writeln!(out, "            {l}");
            }
            for l in &desc_lines {
                let _ = writeln!(out, "{:26}{l}", "");
            }
        }
    }
    out
}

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
            _ => Err(usage(t!("cli.err.missing", what = what))),
        }
    }
    fn value(&mut self, opt: &str) -> Result<String, String> {
        self.next().ok_or_else(|| usage(t!("cli.err.needs_value", option = opt)))
    }
    fn rest(&mut self) -> Vec<String> {
        let r = self.v[self.i.min(self.v.len())..].to_vec();
        self.i = self.v.len();
        r
    }
}

/// The marker in front of an error that is a mistake in the command line (exit status 2, not 1):
/// `main` takes it off. (The text is in the language in use, so it cannot be told by its words.)
pub const USAGE_MARK: char = '\u{1}';

fn usage(text: String) -> String {
    format!("{USAGE_MARK}{text}")
}

fn bad_option(command: &str, option: &str) -> String {
    usage(t!("cli.err.unknown_option", command = command, option = format!("{option:?}")))
}

fn bad_option_plain(option: &str) -> String {
    usage(t!("cli.err.unknown_option_plain", option = format!("{option:?}")))
}

fn bad_command(command: &str, sub: &str) -> String {
    usage(t!("cli.err.unknown_subcommand", command = command, sub = format!("{sub:?}")))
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
        out(&help());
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
            out(&help());
            Ok(ExitCode::SUCCESS)
        }
        "--self-test" => {
            no_more(&mut a)?;
            axross_wifi_core::selftest::run().map_err(|e| format!("self-test: {e}"))?;
            out(&format!("axross-wifi {} ok\n", env!("CARGO_PKG_VERSION")));
            Ok(ExitCode::SUCCESS)
        }
        "version" | "--version" | "-V" => {
            out(&format!("axross-wifi {}\n", env!("CARGO_PKG_VERSION")));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(usage(t!("cli.err.unknown_command", command = format!("{other:?}")))),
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
            other => return Err(bad_option("caps", other)),
        }
    }
    if record.is_some() && replay.is_some() {
        return Err(t!("cli.caps.record_replay"));
    }
    let (mut caps, recording) = read_caps(&caps_source(&replay)?, record.is_some()).map_err(|e| e.to_string())?;
    if let Some(name) = &phy {
        caps.phys.retain(|p| &p.name == name);
        if caps.phys.is_empty() {
            return Err(t!("cli.caps.no_radio", name = format!("{name:?}")));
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
        eprintln!("axross-wifi: {}", t!("cli.caps.recorded", path = path.as_str()));
    }
    out(&if json { caps_json(&caps) + "\n" } else { report::render(&caps, verbose) });
    Ok(ExitCode::SUCCESS)
}

fn helper() -> Result<Helper, String> {
    Helper::connect().map_err(|e| t!("cli.helper_hint", detail = axross_wifi_client::helper::localize(&e)))
}

fn finish(job: &Job) -> Result<(), String> {
    if job.state == "failed" {
        return Err(t!("cli.job_failed", detail = job.message.as_str()));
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
            other => return Err(bad_option("scan", other)),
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
    out(&format!("{}\n", t!("cli.scan.title", phy = s.phy.as_str())));
    let heads = [
        t!("cli.scan.col.mhz"),
        t!("cli.scan.col.networks"),
        t!("cli.scan.col.strongest"),
        t!("cli.scan.col.busy"),
        t!("cli.scan.col.noise"),
    ];
    let w: Vec<usize> = [5, 8, 9, 4, 5].iter().zip(&heads).map(|(d, h)| (*d).max(h.chars().count())).collect();
    out(&format!(
        "  {:<w0$}  {:>w1$}  {:>w2$}  {:>w3$}  {:>w4$}\n",
        heads[0],
        heads[1],
        heads[2],
        heads[3],
        heads[4],
        w0 = w[0],
        w1 = w[1],
        w2 = w[2],
        w3 = w[3],
        w4 = w[4]
    ));
    for c in &s.channels {
        out(&format!(
            "  {:<w0$}  {:>w1$}  {:>w2$}  {:>w3$}  {:>w4$}\n",
            c.freq_mhz,
            c.networks,
            c.strongest_dbm.map(|d| format!("{d:.0} dBm")).unwrap_or_else(|| "-".into()),
            c.busy.map(|b| format!("{:.0}%", b * 100.0)).unwrap_or_else(|| "-".into()),
            c.noise_dbm.map(|n| n.to_string()).unwrap_or_else(|| "-".into()),
            w0 = w[0],
            w1 = w[1],
            w2 = w[2],
            w3 = w[3],
            w4 = w[4],
        ));
    }
    if let Some(r) = v["recommended"].as_array() {
        for x in r {
            out(&format!(
                "{}\n",
                t!("cli.scan.recommended", band = x[0].as_str().unwrap_or(""), channel = x[1].to_string())
            ));
        }
    }
    for n in &s.networks {
        out(&format!(
            "  {}\n",
            t!(
                "cli.scan.seen",
                ssid = format!("{:?}", n.ssid),
                mhz = n.freq_mhz,
                signal = n.signal_dbm.map(|d| format!("{d:.0} dBm")).unwrap_or_default()
            )
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn print_diags(plan: &Plan) {
    for d in &plan.diags {
        let tag = match d.level {
            Level::Error => t!("cli.tag.error"),
            Level::Warning => t!("cli.tag.warning"),
            Level::Info => t!("cli.tag.note"),
        };
        eprintln!("{tag}: {}: {}", d.subject, d.message);
    }
}

fn profile(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional(&t!("cli.what.profile"))?;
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
                return Err(t!("cli.profile.exists", name = name.as_str()));
            }
            let mut p = Profile::new(&name);
            let path = st.save(&mut p)?;
            out(&format!("{}\n", t!("cli.profile.created", path = path.display().to_string())));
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
                    other => return Err(bad_option(&format!("profile {sub}"), other)),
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
                        out(&format!("{}\n", t!("cli.profile.no_errors", name = name.as_str())));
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
        other => return Err(bad_command("profile", other)),
    }
    Ok(ExitCode::SUCCESS)
}

fn render_plan(p: &Plan, configs: bool) -> String {
    let mut s = format!("{}\n", t!("cli.plan.title", profile = p.profile.as_str()));
    for r in &p.radios {
        s.push_str(&t!("cli.plan.radio", id = r.id.as_str(), phy = r.phy_name.as_str()));
        if let Some(c) = &r.channel {
            s.push_str(&format!(
                ", {}",
                t!(
                    "cli.plan.channel",
                    channel = c.number,
                    mhz = c.freq_mhz,
                    width = c.width_mhz,
                    dfs = if c.dfs { ", DFS" } else { "" }
                )
            ));
        }
        s.push('\n');
        for t in &r.takeovers {
            s.push_str(&format!(
                "  {}\n",
                t!("cli.plan.takeover", ifname = t.ifname.as_str(), manager = t.manager.label())
            ));
        }
        for n in &r.park {
            s.push_str(&format!("  {}\n", t!("cli.plan.park", ifname = n.as_str())));
        }
    }
    for n in &p.networks {
        s.push_str(&format!(
            "{}\n",
            t!(
                "cli.plan.network",
                id = n.id.as_str(),
                role = n.role.label(),
                zone = n.zone.as_str(),
                ifaces = n.ifaces.join(", ")
            )
        ));
        for (i, sn, gw) in &n.v4 {
            s.push_str(&format!(
                "  {}\n",
                t!("cli.plan.v4", ifname = i.as_str(), subnet = sn.to_string(), gateway = gw.to_string())
            ));
        }
        for (i, sn) in &n.v6 {
            s.push_str(&format!("  {i}: {sn}\n"));
        }
    }
    for u in &p.units {
        s.push_str(&format!("{}\n", t!("cli.plan.run", id = u.id.as_str(), program = u.kind.program())));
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
        s.push_str(&format!(
            "{}\n",
            t!(
                "cli.plan.join",
                kind = format!("{:?}", j.kind),
                id = format!("{:?}", j.id),
                ifname = j.ifname.as_str(),
                mhz = j.freq_mhz
            )
        ));
    }
    for r in &p.routes {
        s.push_str(&format!(
            "{}\n",
            t!("cli.plan.route", table = r.table, dev = r.dev.as_str(), gateway = format!("{:?}", r.gateway))
        ));
    }
    for r in &p.rules {
        s.push_str(&format!(
            "{}\n",
            t!(
                "cli.plan.rule",
                priority = r.priority,
                src = r.src.as_str(),
                table = r.table,
                suppress = r.suppress_prefixlen.map(|x| format!(" suppress_prefixlength {x}")).unwrap_or_default()
            )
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
    if valid_id(id) { Ok(()) } else { Err(t!("cli.id_invalid", id = format!("{id:?}"))) }
}

fn radio(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional(&t!("cli.what.radio"))?;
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
                            b => return Err(t!("cli.radio.band", band = b)),
                        }
                    }
                    "--channel" => {
                        let v = a.value(&o)?;
                        r.channel = if v == "auto" {
                            ChannelSel::Auto
                        } else {
                            ChannelSel::Fixed(v.parse().map_err(|_| t!("cli.radio.channel"))?)
                        };
                    }
                    "--width" => r.width = a.value(&o)?.parse().map_err(|_| t!("cli.radio.width"))?,
                    "--country" => r.country = Some(a.value(&o)?.to_ascii_uppercase()),
                    "--dfs" => r.dfs = true,
                    "--allow-uplink" => {
                        eprintln!("{}: {}", t!("cli.tag.warning"), t!("cli.radio.allow_uplink", id = id.as_str()));
                        r.allow_uplink_takeover = true
                    }
                    "--force-session" => {
                        eprintln!("{}: {}", t!("cli.tag.warning"), t!("cli.radio.force_session", id = id.as_str()));
                        r.force_session_takeover = true
                    }
                    "--release-from-iwd" => r.release_from_iwd = true,
                    other => return Err(bad_option("radio add", other)),
                }
            }
            edit(&name, |p| {
                if p.radio(&id).is_some() {
                    return Err(t!("cli.radio.exists", id = id.as_str()));
                }
                p.radios.push(r);
                Ok(())
            })
        }
        "rm" => edit(&name, |p| {
            if p.networks.iter().any(|n| n.radio == id) {
                return Err(t!("cli.radio.in_use", id = id.as_str()));
            }
            let before = p.radios.len();
            p.radios.retain(|r| r.id != id);
            if p.radios.len() == before { Err(t!("cli.radio.none", id = id.as_str())) } else { Ok(()) }
        }),
        other => Err(bad_command("radio", other)),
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
            return Err(t!("cli.net.security", value = format!("{o:?}")));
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
                    r => return Err(t!("cli.net.role", value = format!("{r:?}"))),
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
                    m => return Err(t!("cli.net.ipv6", value = format!("{m:?}"))),
                }
            }
            "--dhcp" => {
                n.dhcp = match a.value(&o)?.as_str() {
                    "dnsmasq" => DhcpServer::Dnsmasq,
                    "networkd" => DhcpServer::Networkd,
                    "none" => DhcpServer::None,
                    m => return Err(t!("cli.net.dhcp", value = format!("{m:?}"))),
                }
            }
            "--client" => {
                n.client = match a.value(&o)?.as_str() {
                    "dhcpcd" => ClientMode::Dhcpcd,
                    "networkd" => ClientMode::Networkd,
                    "static" => ClientMode::Static,
                    "none" => ClientMode::None,
                    m => return Err(t!("cli.net.client", value = format!("{m:?}"))),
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
                        return Err(t!("cli.net.server_domain"));
                    }
                }
            }
            "--no-dns" => n.dns = false,
            other => return Err(bad_option_plain(other)),
        }
    }
    Ok(())
}

fn net(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional(&t!("cli.what.net"))?;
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
                if n.enabled { String::new() } else { format!(" ({})", t!("cli.net.disabled")) }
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
                return Err(usage(t!("cli.net.add_needs")));
            }
            edit(&name, |p| {
                if p.network(&id).is_some() {
                    return Err(t!("cli.net.exists", id = id.as_str()));
                }
                p.networks.push(n);
                Ok(())
            })
        }
        "set" => {
            let st = store()?;
            let mut p = st.load(&name)?;
            let n = p.networks.iter_mut().find(|n| n.id == id).ok_or_else(|| t!("cli.net.none", id = id.as_str()))?;
            net_options(a, n)?;
            st.save(&mut p)?;
            Ok(ExitCode::SUCCESS)
        }
        "rm" => edit(&name, |p| {
            let before = p.networks.len();
            p.networks.retain(|n| n.id != id);
            p.layout.remove(&format!("network:{id}"));
            if p.networks.len() == before { Err(t!("cli.net.none", id = id.as_str())) } else { Ok(()) }
        }),
        "up" | "down" => {
            let on = sub == "up";
            let _ = edit(&name, |p| {
                let n =
                    p.networks.iter_mut().find(|n| n.id == id).ok_or_else(|| t!("cli.net.none", id = id.as_str()))?;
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
                "{}\n",
                if on {
                    t!("cli.net.enabled_in", id = id.as_str(), name = name.as_str())
                } else {
                    t!("cli.net.disabled_in", id = id.as_str(), name = name.as_str())
                }
            ));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(bad_command("net", other)),
    }
}

fn zone(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional(&t!("cli.what.zone"))?;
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
                            v => return Err(t!("cli.zone.host_access", value = format!("{v:?}"))),
                        }
                    }
                    other => return Err(bad_option("zone add", other)),
                }
            }
            edit(&name, |p| {
                if p.zone(&id).is_some() {
                    return Err(t!("cli.zone.exists", id = id.as_str()));
                }
                p.zones.push(z);
                Ok(())
            })
        }
        "rm" => edit(&name, |p| {
            if p.networks.iter().any(|n| n.zone == id) {
                return Err(t!("cli.zone.in_use", id = id.as_str()));
            }
            p.zones.retain(|z| z.id != id);
            p.policies.retain(|x| x.from != id && x.to != id);
            Ok(())
        }),
        other => Err(bad_command("zone", other)),
    }
}

fn parse_action(s: &str) -> Result<Action, String> {
    Ok(match s {
        "allow" => Action::Allow,
        "nat" => Action::Nat,
        "internet" => Action::Internet,
        "deny" => Action::Deny,
        o => return Err(t!("cli.policy.action", value = format!("{o:?}"))),
    })
}

fn policy(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional(&t!("cli.what.policy"))?;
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
                    return Err(t!("cli.policy.exists", from = from.as_str(), to = to.as_str()));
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
                if p.policies.len() == before {
                    Err(t!("cli.policy.none", from = from.as_str(), to = to.as_str()))
                } else {
                    Ok(())
                }
            })
        }
        other => Err(bad_command("policy", other)),
    }
}

fn routes(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional(&t!("cli.what.routes"))?;
    if sub != "suggest" {
        return Err(bad_command("routes", &sub));
    }
    let name = a.positional("NAME")?;
    let (mut json, mut apply, mut replay) = (false, None, None);
    while let Some(o) = a.next() {
        match o.as_str() {
            "--json" => json = true,
            "--apply" => apply = Some(a.value(&o)?),
            "--replay" => replay = Some(a.value(&o)?),
            other => return Err(bad_option("routes suggest", other)),
        }
    }
    let st = store()?;
    let p = st.load(&name)?;
    let caps = load_caps(&replay)?;
    let host = if replay.is_some() { axross_wifi_core::host::HostState::default() } else { host_state(&caps) };
    let plan = preview(&p, Some(&st.secrets()?), &caps, &host);
    let sugg = suggest::suggest(&p, &plan, &host);
    if let Some(id) = apply {
        let s = sugg.iter().find(|s| s.id == id).ok_or_else(|| t!("cli.routes.none", id = id.as_str()))?;
        let mut np = suggest::apply(&p, &s.change)?;
        st.save(&mut np)?;
        out(&format!("{}\n", t!("cli.routes.applied", name = name.as_str(), title = s.title.as_str())));
        return Ok(ExitCode::SUCCESS);
    }
    if json {
        out(&format!("{}\n", serde_json::to_string_pretty(&sugg).unwrap_or_default()));
    } else if sugg.is_empty() {
        out(&format!("{}\n", t!("cli.routes.empty")));
    } else {
        for s in &sugg {
            out(&format!("[{}] {}\n    {}\n", s.id, s.title, s.explanation));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn fw(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional(&t!("cli.what.fw"))?;
    if sub != "show" {
        return Err(bad_command("fw", &sub));
    }
    let mut name = None;
    let mut json = false;
    while let Some(o) = a.next() {
        match o.as_str() {
            "--json" => json = true,
            n if !n.starts_with('-') => name = Some(n.to_string()),
            other => return Err(bad_option("fw show", other)),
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
                return Err(t!("cli.fw.nothing_runs"));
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
            other => return Err(bad_option("up", other)),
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
            .filter(|d| d.key == "plan.radio.iwd_blocks")
            .filter_map(|d| d.subject.strip_prefix("radio:").map(str::to_string))
            .collect();
        if !iwd.is_empty()
            && term::ask(&format!(
                "{} ",
                t!("cli.up.iwd_prompt", cards = iwd.join(", "), name = name.as_str(), yes = term::yes_no())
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
            return Err(t!("cli.up.yes_refused", name = name.as_str(), cards = plan.session_risk.join(", ")));
        }
    }
    let h = helper()?;
    let job = h.wait(h.apply(&p, &secrets, confirm)?, Duration::from_secs(timeout))?;
    finish(&job)?;
    out(&format!("{}\n", t!("cli.up.is_up", name = name.as_str())));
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
                eprintln!("axross-wifi: {}", t!("cli.up.yes_not_kept", cards = risk.join(", ")));
            }
            eprintln!("axross-wifi: {}", t!("cli.up.risk_taken", cards = risk.join(", ")));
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
            yes || term::ask(&format!("{} ", t!("cli.up.keep_ask", secs = secs, yes = term::yes_no())))
        } else {
            let word = t!("cli.up.keep_word");
            term::answer(&format!("{} ", t!("cli.up.keep_type", secs = secs, word = word.as_str())))
                .is_some_and(|a| a == word || a == "keep")
        };
        if keep {
            let j = h.wait(h.confirm(&id)?, Duration::from_secs(30))?;
            finish(&j)?;
            out(&format!("{}\n", t!("cli.kept")));
        } else {
            let j = h.wait(h.revert(&id)?, Duration::from_secs(120))?;
            finish(&j)?;
            out(&format!("{}\n", t!("cli.up.reverted")));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn down() -> Result<ExitCode, String> {
    let h = helper()?;
    finish(&h.wait(h.stop()?, Duration::from_secs(120))?)?;
    out(&format!("{}\n", t!("cli.down.done")));
    Ok(ExitCode::SUCCESS)
}

fn confirm(a: &mut Args) -> Result<ExitCode, String> {
    let id = a.positional("ID")?;
    let h = helper()?;
    finish(&h.wait(h.confirm(&id)?, Duration::from_secs(30))?)?;
    out(&format!("{}\n", t!("cli.kept")));
    Ok(ExitCode::SUCCESS)
}

fn revert(a: &mut Args) -> Result<ExitCode, String> {
    let id = a.positional("ID")?;
    no_more(a)?;
    let h = helper()?;
    finish(&h.wait(h.revert(&id)?, Duration::from_secs(120))?)?;
    out(&format!("{}\n", t!("cli.reverted")));
    Ok(ExitCode::SUCCESS)
}

fn status(a: &mut Args) -> Result<ExitCode, String> {
    let mut json = false;
    for x in a.rest() {
        match x.as_str() {
            "--json" => json = true,
            other => return Err(bad_option("status", other)),
        }
    }
    let st = match helper()?.status() {
        Ok(s) => s,
        Err(e) if e == axross_wifi_client::helper::NOT_RUNNING => {
            out(&if json {
                "{\"profile\": null, \"helper\": \"not running\"}\n".to_string()
            } else {
                format!("{}\n", t!("cli.status.helper_down"))
            });
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => return Err(e),
    };
    if json {
        out(&format!("{}\n", serde_json::to_string_pretty(&st).unwrap_or_default()));
        return Ok(ExitCode::SUCCESS);
    }
    out(&format!("{}\n", t!("cli.status.helper", version = st["version"].as_str().unwrap_or("?"))));
    match st["profile"].as_str() {
        None => out(&format!("{}\n", t!("cli.status.nothing"))),
        Some(p) => {
            out(&format!("{}\n", t!("cli.status.profile", name = p)));
            for u in st["units"].as_array().cloned().unwrap_or_default() {
                out(&format!(
                    "  {:<22} {}{}\n",
                    u["id"].as_str().unwrap_or(""),
                    if u["running"].as_bool() == Some(true) {
                        t!("cli.status.running")
                    } else {
                        t!("cli.status.stopped")
                    },
                    if u["failed"].as_bool() == Some(true) {
                        format!(" ({})", t!("cli.status.failed"))
                    } else {
                        String::new()
                    }
                ));
            }
            for n in st["networks"].as_array().cloned().unwrap_or_default() {
                out(&format!(
                    "  {}\n",
                    t!(
                        "cli.status.network",
                        id = n["id"].as_str().unwrap_or(""),
                        ifaces = n["ifaces"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
                            .unwrap_or_default()
                    )
                ));
            }
        }
    }
    if let Some(pc) = st["pending_confirmation"].as_object() {
        out(&format!(
            "{}\n",
            t!("cli.status.pending", id = pc["id"].as_str().unwrap_or(""), secs = pc["seconds_left"].to_string())
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn log(a: &mut Args) -> Result<ExitCode, String> {
    let mut follow = false;
    for x in a.rest() {
        match x.as_str() {
            "--follow" | "-f" => follow = true,
            other => return Err(bad_option("log", other)),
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
    let sub = a.positional(&t!("cli.what.autostart"))?;
    match sub.as_str() {
        "enable" => {
            let name = a.positional("NAME")?;
            let st = store()?;
            let p = st.load(&name)?;
            let s = st.secrets()?;
            let h = helper()?;
            finish(&h.wait(h.autostart(Some((&p, &s)))?, Duration::from_secs(60))?)?;
            out(&format!("{}\n", t!("cli.autostart.enabled", name = name.as_str())));
        }
        "disable" => {
            let h = helper()?;
            finish(&h.wait(h.autostart(None)?, Duration::from_secs(60))?)?;
            out(&format!("{}\n", t!("cli.autostart.disabled")));
        }
        "status" => {
            let on = std::path::Path::new("/var/lib/axross-wifi/autostart.toml").exists()
                || std::process::Command::new("systemctl")
                    .args(["is-enabled", "--quiet", "axross-wifi-autostart.service"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
            out(&format!("{}\n", if on { t!("cli.autostart.status_on") } else { t!("cli.autostart.status_off") }));
        }
        other => return Err(bad_command("autostart", other)),
    }
    Ok(ExitCode::SUCCESS)
}

/// The most a secret may hold (a PEM certificate chain fits).
const SECRET_MAX: u64 = 64 * 1024;

fn read_capped(r: impl std::io::Read, what: &str) -> Result<String, String> {
    let mut v = Vec::new();
    r.take(SECRET_MAX + 1).read_to_end(&mut v).map_err(|e| format!("{what}: {e}"))?;
    if v.len() as u64 > SECRET_MAX {
        return Err(t!("cli.secret.too_large", what = what, kib = SECRET_MAX / 1024));
    }
    String::from_utf8(v).map_err(|_| t!("cli.secret.not_utf8", what = what))
}

fn secret(a: &mut Args) -> Result<ExitCode, String> {
    let sub = a.positional(&t!("cli.what.secret"))?;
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
                return Err(t!("cli.secret.none", name = name.as_str()));
            }
        }
        "set" => {
            let name = a.positional("NAME")?;
            need_id(&name)?;
            let mut file = None;
            while let Some(o) = a.next() {
                match o.as_str() {
                    "--file" => file = Some(a.value(&o)?),
                    other => return Err(bad_option("secret set", other)),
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
                    let again = term::read_hidden(&format!("{}: ", t!("cli.secret.again")))?;
                    if v != again {
                        return Err(t!("cli.secret.differ"));
                    }
                    v
                }
                // all of stdin (a PEM file has many lines); one final newline
                // is not part of a passphrase
                None => one_line(read_capped(std::io::stdin().lock(), "stdin")?),
            };
            if value.is_empty() {
                return Err(t!("cli.secret.empty"));
            }
            st.set_secret(&name, &value)?;
            eprintln!("axross-wifi: {}", t!("cli.secret.stored", name = name.as_str(), place = st.secrets_where()));
        }
        other => return Err(bad_command("secret", other)),
    }
    Ok(ExitCode::SUCCESS)
}

/// No arguments left (a typo is an error, not ignored).
fn no_more(a: &mut Args) -> Result<(), String> {
    match a.next() {
        None => Ok(()),
        Some(x) => Err(bad_option_plain(&x)),
    }
}
