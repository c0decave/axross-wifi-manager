//! The executor: brings the machine from what runs to what a plan says
//! (docs/DESIGN.md § 3.5), supervises the programs, keeps a journal for
//! crash cleanup (§ 1.4) and reverts firewall and routing changes that are
//! not confirmed in time (§ 5.4).
//!
//! A failing step tears everything down to a clean state (cards handed
//! back) rather than leaving a half-built setup.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axross_wifi_core::caps::IfType;
use axross_wifi_core::firewall;
use axross_wifi_core::net::{IfAddr, is_own_ifname};
use axross_wifi_core::plan::{CreatedBy, Gateway, JoinKind, JoinPlan, Plan, RUN_DIR, Ready, Takeover, Unit, UnitKind};
use serde::{Deserialize, Serialize};

use crate::log::Log;
use crate::system::{Pid, RouteOp, RuleOp, System};

pub const JOURNAL: &str = "/run/axross-wifi/state.json";
const RESTART_DELAYS_MS: [u64; 5] = [1000, 2000, 4000, 8000, 16000];
const RESTART_WINDOW_MS: u64 = 120_000;
const STOP_GRACE: Duration = Duration::from_secs(5);

/// What the journal keeps (no secrets).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Journal {
    pub profile: Option<String>,
    pub ifaces: Vec<String>,
    pub parked: Vec<(String, bool)>,
    pub taken: Vec<Takeover>,
    pub sysctls: BTreeMap<String, String>,
    pub nft: bool,
    pub runtime_files: Vec<String>,
    /// unit id, program, pid
    pub children: Vec<(String, String, Pid)>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct UnitState {
    pub id: String,
    pub kind: UnitKind,
    #[serde(skip)]
    pub hash: u64,
    pub pid: Option<Pid>,
    pub running: bool,
    pub failed: bool,
    pub restarts: usize,
    #[serde(skip)]
    pub exits_ms: Vec<u64>,
    #[serde(skip)]
    pub next_start_ms: Option<u64>,
    pub networks: Vec<String>,
}

#[derive(Clone, Debug)]
struct Pending {
    id: String,
    uid: u32,
    deadline_ms: u64,
    prev_nft: Option<serde_json::Value>,
    prev_routes: Vec<RouteOp>,
    prev_rules: Vec<RuleOp>,
}

/// A deferred route: its gateway comes from a DHCP lease not there yet.
#[derive(Clone, Debug, PartialEq)]
struct RouteState {
    op: RouteOp,
    gw: Option<IpAddr>,
    installed: bool,
}

pub struct Executor<S: System> {
    pub sys: S,
    pub log: Arc<Mutex<Log>>,
    plan: Option<Plan>,
    units: BTreeMap<String, UnitState>,
    unit_defs: BTreeMap<String, Unit>,
    journal: Journal,
    routes: Vec<RouteState>,
    rules: Vec<RuleOp>,
    joins: Vec<JoinPlan>,
    addrs: Vec<(String, IfAddr)>,
    pending: Option<Pending>,
    counter: u64,
    /// When the routes waiting for a DHCP gateway were last looked at.
    routes_checked_ms: u64,
}

fn unit_hash(u: &Unit) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for f in &u.files {
        f.name.hash(&mut h);
        f.content.hash(&mut h);
    }
    format!("{:?}", u.args).hash(&mut h);
    h.finish()
}

fn route_op(r: &axross_wifi_core::plan::RoutePlan) -> RouteOp {
    RouteOp {
        table: r.table,
        dst: r.dst.clone(),
        dev: r.dev.clone(),
        gateway: r.gateway.clone(),
        v6: r.v6,
        metric: r.metric,
    }
}

fn rule_op(r: &axross_wifi_core::plan::RulePlan) -> RuleOp {
    RuleOp {
        priority: r.priority,
        src: r.src.clone(),
        table: r.table,
        suppress_prefixlen: r.suppress_prefixlen,
        v6: r.v6,
    }
}

fn create_type(t: IfType) -> IfType {
    // hostapd switches an interface to AP itself; creating it as a station
    // works with every driver that can do AP
    if t == IfType::Ap { IfType::Station } else { t }
}

impl<S: System> Executor<S> {
    pub fn new(sys: S, log: Arc<Mutex<Log>>) -> Executor<S> {
        Executor {
            sys,
            log,
            plan: None,
            units: BTreeMap::new(),
            unit_defs: BTreeMap::new(),
            journal: Journal::default(),
            routes: Vec::new(),
            rules: Vec::new(),
            joins: Vec::new(),
            addrs: Vec::new(),
            pending: None,
            counter: 0,
            routes_checked_ms: 0,
        }
    }

    fn note(&self, line: impl Into<String>) {
        if let Ok(mut l) = self.log.lock() {
            l.push("helper", &line.into());
        }
    }

    pub fn profile(&self) -> Option<&str> {
        self.plan.as_ref().map(|p| p.profile.as_str())
    }

    pub fn plan(&self) -> Option<&Plan> {
        self.plan.as_ref()
    }

    #[cfg(test)]
    pub fn units(&self) -> Vec<UnitState> {
        self.units.values().cloned().collect()
    }

    pub fn pending(&mut self) -> Option<(String, u64)> {
        let now = self.sys.now_ms();
        self.pending.as_ref().map(|p| (p.id.clone(), p.deadline_ms.saturating_sub(now) / 1000))
    }

    fn save_journal(&mut self) {
        self.journal.profile = self.plan.as_ref().map(|p| p.profile.clone());
        self.journal.children = self
            .units
            .values()
            .filter_map(|u| u.pid.map(|pid| (u.id.clone(), u.kind.program().to_string(), pid)))
            .collect();
        let text = serde_json::to_string_pretty(&self.journal).unwrap_or_default();
        if let Err(e) = self.sys.write_file(JOURNAL, &text, 0o600) {
            self.note(format!("could not write the journal: {e}"));
        }
    }

    /// Bring the machine to `plan`. Returns the confirmation id when the
    /// firewall or routing changed and `confirm` asks for it.
    pub fn apply(&mut self, plan: Plan, uid: u32, confirm: bool) -> Result<Option<String>, String> {
        if plan.has_errors() {
            let errs: Vec<String> = plan.errors().map(|d| format!("{}: {}", d.subject, d.message)).collect();
            return Err(format!("the plan has errors: {}", errs.join("; ")));
        }
        if let Some(p) = self.pending.take() {
            self.note(format!("a new apply replaces the unconfirmed change {}", p.id));
        }
        if let Ok(mut l) = self.log.lock() {
            l.set_secrets(plan.secret_values());
        }
        self.note(format!("applying profile {}", plan.profile));
        let prev_nft = self.plan.as_ref().map(|p| p.nft.clone()).filter(|_| self.journal.nft);
        let prev_routes: Vec<RouteOp> = self.routes.iter().map(|r| r.op.clone()).collect();
        let prev_rules = self.rules.clone();
        match self.reconcile(&plan) {
            Ok(fw_changed) => {
                self.plan = Some(plan);
                self.save_journal();
                let secs = self.plan.as_ref().map(|p| p.confirm_seconds).unwrap_or(30);
                if fw_changed && confirm {
                    self.counter += 1;
                    let id = format!("c{}-{}", self.sys.now_ms(), self.counter);
                    let deadline_ms = self.sys.now_ms() + secs as u64 * 1000;
                    self.pending =
                        Some(Pending { id: id.clone(), uid, deadline_ms, prev_nft, prev_routes, prev_rules });
                    self.note(format!("firewall/routing changed: confirm {id} within {secs} s or it is reverted"));
                    Ok(Some(id))
                } else {
                    Ok(None)
                }
            }
            Err(e) => {
                self.note(format!("apply failed: {e}; tearing down"));
                self.stop_all();
                Err(e)
            }
        }
    }

    /// Returns whether the firewall or the routing changed.
    fn reconcile(&mut self, plan: &Plan) -> Result<bool, String> {
        let old = self.plan.clone();
        let want_units: BTreeMap<String, (u64, &Unit)> =
            plan.units.iter().map(|u| (u.id.clone(), (unit_hash(u), u))).collect();
        let want_ifaces: Vec<&axross_wifi_core::plan::IfacePlan> =
            plan.interfaces.iter().filter(|i| i.created_by == CreatedBy::Helper).collect();
        let want_names: BTreeSet<String> = want_ifaces.iter().map(|i| i.name.clone()).collect();
        let old_ifaces: Vec<axross_wifi_core::plan::IfacePlan> = old
            .as_ref()
            .map(|p| p.interfaces.iter().filter(|i| i.created_by == CreatedBy::Helper).cloned().collect())
            .unwrap_or_default();
        // interfaces whose phy or type changed are made anew
        let remade: BTreeSet<String> = old_ifaces
            .iter()
            .filter(|o| {
                want_ifaces
                    .iter()
                    .any(|w| w.name == o.name && (w.phy != o.phy || w.iftype != o.iftype || w.mac != o.mac))
            })
            .map(|o| o.name.clone())
            .collect();
        let gone_ifaces: Vec<String> =
            self.journal.ifaces.iter().filter(|n| !want_names.contains(*n) || remade.contains(*n)).cloned().collect();

        // 1. stop units that are gone, changed, or sit on an interface that goes
        let stop: Vec<String> = self
            .units
            .values()
            .filter(|u| match want_units.get(&u.id) {
                None => true,
                Some((h, def)) => *h != u.hash || def.ifaces.iter().any(|i| gone_ifaces.contains(i)),
            })
            .map(|u| u.id.clone())
            .collect();
        for id in stop.iter().rev() {
            self.stop_unit(id);
        }
        // 2. joins and addresses that go
        let leave: Vec<JoinPlan> =
            self.joins.iter().filter(|j| !plan.joins.contains(j) || gone_ifaces.contains(&j.ifname)).cloned().collect();
        for j in leave {
            let _ = self.sys.leave(j.kind == JoinKind::Mesh, &j.ifname);
            self.joins.retain(|x| *x != j);
        }
        let want_addrs: Vec<(String, IfAddr)> = plan.addresses.iter().map(|a| (a.ifname.clone(), a.addr)).collect();
        let drop_addrs: Vec<(String, IfAddr)> =
            self.addrs.iter().filter(|a| !want_addrs.contains(a)).cloned().collect();
        for (i, a) in drop_addrs {
            if !gone_ifaces.contains(&i) {
                let _ = self.sys.del_addr(&i, &a);
            }
            self.addrs.retain(|x| !(x.0 == i && x.1 == a));
        }
        // 3. interfaces that go
        for name in &gone_ifaces {
            self.sys.del_interface(name)?;
            self.journal.ifaces.retain(|n| n != name);
            self.note(format!("deleted interface {name}"));
        }
        // 4. radios no longer used: unpark, hand back
        let want_parked: Vec<String> = plan.radios.iter().flat_map(|r| r.park.iter().cloned()).collect();
        let unpark: Vec<(String, bool)> =
            self.journal.parked.iter().filter(|(n, _)| !want_parked.contains(n)).cloned().collect();
        for (n, was_up) in unpark {
            if was_up {
                let _ = self.sys.set_link(&n, true);
            }
            self.journal.parked.retain(|(x, _)| *x != n);
        }
        let want_taken: Vec<Takeover> = plan.radios.iter().flat_map(|r| r.takeovers.iter().cloned()).collect();
        let back: Vec<Takeover> = self.journal.taken.iter().filter(|t| !want_taken.contains(t)).cloned().collect();
        for t in back {
            if let Err(e) = self.sys.hand_back(&t.ifname, &t.manager) {
                self.note(format!("handing {} back to {}: {e}", t.ifname, t.manager.label()));
            }
            self.journal.taken.retain(|x| *x != t);
        }
        self.save_journal();
        // 5. runtime files (udev first: our new interfaces are ignored by
        // NetworkManager and networkd from the start)
        let want_files: Vec<String> = plan.runtime_files.iter().map(|f| f.path.clone()).collect();
        let old_files: Vec<(String, String)> = old
            .as_ref()
            .map(|p| p.runtime_files.iter().map(|f| (f.path.clone(), f.content.clone())).collect())
            .unwrap_or_default();
        let mut files_changed = false;
        for f in &plan.runtime_files {
            if !old_files.iter().any(|(p, c)| *p == f.path && *c == f.content)
                || !self.journal.runtime_files.contains(&f.path)
            {
                let dir = f.path.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
                self.sys.make_dir(&dir)?;
                self.sys.write_file(&f.path, &f.content, 0o644)?;
                files_changed = true;
                if !self.journal.runtime_files.contains(&f.path) {
                    self.journal.runtime_files.push(f.path.clone());
                }
            }
        }
        for p in self.journal.runtime_files.clone() {
            if !want_files.contains(&p) {
                let _ = self.sys.remove_file(&p);
                self.journal.runtime_files.retain(|x| *x != p);
                files_changed = true;
            }
        }
        if files_changed {
            let _ = self.sys.reload_udev();
            if want_files.iter().chain(old_files.iter().map(|(p, _)| p)).any(|p| p.starts_with("/run/systemd/network/"))
            {
                let _ = self.sys.reload_networkd();
            }
        }
        // 6. new radios: release from their managers, park their netdevs
        for t in want_taken {
            if !self.journal.taken.contains(&t) {
                self.sys
                    .release(&t.ifname, &t.manager)
                    .map_err(|e| format!("releasing {} from {}: {e}", t.ifname, t.manager.label()))?;
                self.journal.taken.push(t.clone());
                self.note(format!("took {} over from {}", t.ifname, t.manager.label()));
            }
        }
        for n in want_parked {
            if !self.journal.parked.iter().any(|(x, _)| *x == n) {
                let was_up = self.sys.link_up(&n)?.unwrap_or(false);
                self.journal.parked.push((n.clone(), was_up));
                self.save_journal();
                self.sys.set_link(&n, false)?;
            }
        }
        // 7. interfaces
        for i in &want_ifaces {
            if !self.journal.ifaces.contains(&i.name) {
                if !is_own_ifname(&i.name) {
                    return Err(format!("refusing to create {}: not one of ours", i.name));
                }
                self.sys.new_interface(i.phy, &i.name, create_type(i.iftype))?;
                self.journal.ifaces.push(i.name.clone());
                self.save_journal();
                if let Some(m) = &i.mac {
                    self.sys.set_mac(&i.name, m)?;
                }
                self.note(format!("created interface {} on phy {}", i.name, i.phy));
            }
        }
        // 8. hostapd and wpa_supplicant
        for kind in [UnitKind::Hostapd, UnitKind::WpaSupplicant] {
            for u in plan.units.iter().filter(|u| u.kind == kind) {
                if !self.units.contains_key(&u.id) {
                    self.start_unit(u)?;
                    self.wait_ready(u, plan)?;
                }
            }
        }
        // 9. joins
        for j in &plan.joins {
            if !self.joins.contains(j) {
                self.sys.set_link(&j.ifname, true)?;
                self.sys.join(
                    j.kind == JoinKind::Mesh,
                    &j.ifname,
                    j.id.as_bytes(),
                    j.freq_mhz,
                    j.width_mhz,
                    j.center_mhz,
                    j.beacon_interval,
                )?;
                self.joins.push(j.clone());
                self.note(format!("{} joined {:?} on {} MHz", j.ifname, j.kind, j.freq_mhz));
            }
        }
        // 10. addresses (interfaces of stations come up through
        // wpa_supplicant; ours with addresses are brought up here)
        for (i, a) in &want_addrs {
            if !self.addrs.contains(&(i.clone(), *a)) {
                self.sys.set_link(i, true)?;
                self.sys.add_addr(i, a)?;
                self.addrs.push((i.clone(), *a));
            }
        }
        // 11. sysctls
        let want_sysctl: BTreeMap<String, String> =
            plan.sysctls.iter().map(|s| (s.key.clone(), s.value.clone())).collect();
        for (k, old_v) in self.journal.sysctls.clone() {
            if !want_sysctl.contains_key(&k) {
                let _ = self.sys.sysctl(&k, &old_v);
                self.journal.sysctls.remove(&k);
            }
        }
        for (k, v) in &want_sysctl {
            let old_v = self.sys.sysctl(k, v)?;
            self.journal.sysctls.entry(k.clone()).or_insert(old_v);
        }
        self.save_journal();
        // 12. firewall
        let nft_changed = old.as_ref().map(|p| p.nft != plan.nft).unwrap_or(true) || !self.journal.nft;
        if nft_changed {
            if !firewall::only_our_table(&plan.nft) {
                return Err("internal: the ruleset touches more than our table".into());
            }
            self.sys.nft(&plan.nft, true)?;
            self.sys.nft(&plan.nft, false)?;
            self.journal.nft = true;
            self.save_journal();
            self.note("firewall table inet axross_wifi applied");
        }
        // 13. routes and rules
        let want_routes: Vec<RouteOp> = plan.routes.iter().map(route_op).collect();
        let want_rules: Vec<RuleOp> = plan.rules.iter().map(rule_op).collect();
        let routing_changed =
            want_routes != self.routes.iter().map(|r| r.op.clone()).collect::<Vec<_>>() || want_rules != self.rules;
        for r in self.routes.clone() {
            if !want_routes.contains(&r.op) {
                if r.installed {
                    let _ = self.sys.del_route(&r.op, r.gw);
                }
                self.routes.retain(|x| x.op != r.op);
            }
        }
        for r in self.rules.clone() {
            if !want_rules.contains(&r) {
                let _ = self.sys.del_rule(&r);
                self.rules.retain(|x| *x != r);
            }
        }
        for op in want_routes {
            if !self.routes.iter().any(|x| x.op == op) {
                self.routes.push(RouteState { op, gw: None, installed: false });
            }
        }
        self.install_routes();
        for r in want_rules {
            if !self.rules.contains(&r) {
                self.sys.add_rule(&r)?;
                self.rules.push(r);
            }
        }
        // 14. dnsmasq and dhcpcd
        for kind in [UnitKind::Dnsmasq, UnitKind::Dhcpcd] {
            for u in plan.units.iter().filter(|u| u.kind == kind) {
                if !self.units.contains_key(&u.id) {
                    self.start_unit(u)?;
                    self.wait_ready(u, plan)?;
                }
            }
        }
        Ok(nft_changed || routing_changed)
    }

    /// Install the routes that wait for a gateway (a DHCP lease).
    fn install_routes(&mut self) {
        let mut log = Vec::new();
        for r in &mut self.routes {
            let gw = match &r.op.gateway {
                Gateway::Fixed(ip) => Some(*ip),
                Gateway::OnLink => None,
                Gateway::FromMain => match self.sys.gateway_of(&r.op.dev, r.op.v6) {
                    Ok(Some(g)) => Some(g),
                    _ => {
                        if r.installed {
                            // the lease went away: keep the old route
                            continue;
                        }
                        continue;
                    }
                },
            };
            if r.installed && r.gw == gw {
                continue;
            }
            if r.installed {
                let _ = self.sys.del_route(&r.op, r.gw);
            }
            match self.sys.add_route(&r.op, gw) {
                Ok(()) => {
                    r.installed = true;
                    r.gw = gw;
                    log.push(format!("route in table {} via {} ({:?})", r.op.table, r.op.dev, gw));
                }
                Err(e) => log.push(format!("route in table {} via {}: {e}", r.op.table, r.op.dev)),
            }
        }
        for l in log {
            self.note(l);
        }
    }

    fn unit_dir(id: &str) -> String {
        format!("{RUN_DIR}/{id}")
    }

    fn start_unit(&mut self, u: &Unit) -> Result<(), String> {
        let dir = Self::unit_dir(&u.id);
        self.sys.make_dir(&dir)?;
        for f in &u.files {
            if f.name.contains('/') || f.name.starts_with('.') {
                return Err(format!("internal: bad file name {}", f.name));
            }
            self.sys.write_file(&format!("{dir}/{}", f.name), &f.content, 0o600)?;
        }
        let pid = self.sys.spawn(u, &dir)?;
        self.units.insert(
            u.id.clone(),
            UnitState {
                id: u.id.clone(),
                kind: u.kind,
                hash: unit_hash(u),
                pid: Some(pid),
                running: true,
                failed: false,
                restarts: 0,
                exits_ms: Vec::new(),
                next_start_ms: None,
                networks: u.networks.clone(),
            },
        );
        self.unit_defs.insert(u.id.clone(), u.clone());
        self.save_journal();
        self.note(format!("started {} (pid {pid})", u.id));
        Ok(())
    }

    fn wait_ready(&mut self, u: &Unit, plan: &Plan) -> Result<(), String> {
        let dfs = plan.radios.iter().any(|r| r.channel.as_ref().is_some_and(|c| c.dfs));
        let budget_ms: u64 = match u.ready {
            Ready::HostapdEnabled if dfs => 150_000,
            Ready::HostapdEnabled => 30_000,
            Ready::WpaConnected => 0,
            Ready::Running => 1_000,
        };
        let start = self.sys.now_ms();
        let pid = self.units.get(&u.id).and_then(|s| s.pid).unwrap_or(0);
        loop {
            if let Some(code) = self.sys.exited(pid) {
                return Err(format!("{} exited at start (status {code}); see the log", u.id));
            }
            let elapsed = self.sys.now_ms().saturating_sub(start);
            match u.ready {
                Ready::Running | Ready::WpaConnected => {
                    if elapsed >= budget_ms {
                        return Ok(());
                    }
                }
                Ready::HostapdEnabled => {
                    let all = u.ifaces.iter().all(|i| {
                        let sock = format!("{}/ctrl/{i}", Self::unit_dir(&u.id));
                        self.sys.ctrl(&sock, "STATUS").map(|s| s.lines().any(|l| l == "state=ENABLED")).unwrap_or(false)
                    });
                    if all {
                        return Ok(());
                    }
                    if elapsed >= budget_ms {
                        return Err(format!("{} did not come up within {} s", u.id, budget_ms / 1000));
                    }
                }
            }
            self.sys.sleep(Duration::from_millis(250));
        }
    }

    fn stop_unit(&mut self, id: &str) {
        if let Some(u) = self.units.remove(id) {
            if let Some(pid) = u.pid
                && self.sys.exited(pid).is_none()
            {
                let _ = self.sys.stop(pid, STOP_GRACE);
            }
            let dir = Self::unit_dir(id);
            if let Some(def) = self.unit_defs.remove(id) {
                for f in &def.files {
                    let _ = self.sys.remove_file(&format!("{dir}/{}", f.name));
                }
            }
            let _ = self.sys.remove_dir(&dir);
            self.note(format!("stopped {id}"));
        }
        self.save_journal();
    }

    /// Tear everything down and hand the cards back.
    pub fn stop_all(&mut self) {
        self.pending = None;
        let ids: Vec<String> = self.units.keys().cloned().collect();
        for id in ids.iter().rev() {
            self.stop_unit(id);
        }
        for j in std::mem::take(&mut self.joins) {
            let _ = self.sys.leave(j.kind == JoinKind::Mesh, &j.ifname);
        }
        for r in std::mem::take(&mut self.routes) {
            if r.installed {
                let _ = self.sys.del_route(&r.op, r.gw);
            }
        }
        for r in std::mem::take(&mut self.rules) {
            let _ = self.sys.del_rule(&r);
        }
        let _ = self.sys.flush_ours();
        if self.journal.nft {
            if let Err(e) = self.sys.nft(&firewall::remove(), false) {
                self.note(format!("removing the firewall table: {e}"));
            }
            self.journal.nft = false;
        }
        for (k, v) in std::mem::take(&mut self.journal.sysctls) {
            let _ = self.sys.sysctl(&k, &v);
        }
        self.addrs.clear();
        for name in std::mem::take(&mut self.journal.ifaces) {
            if is_own_ifname(&name)
                && let Err(e) = self.sys.del_interface(&name)
            {
                self.note(format!("deleting {name}: {e}"));
            }
        }
        let mut reload_networkd = false;
        for p in std::mem::take(&mut self.journal.runtime_files) {
            reload_networkd |= p.starts_with("/run/systemd/network/");
            let _ = self.sys.remove_file(&p);
        }
        let _ = self.sys.reload_udev();
        if reload_networkd {
            let _ = self.sys.reload_networkd();
        }
        for (n, was_up) in std::mem::take(&mut self.journal.parked) {
            if was_up {
                let _ = self.sys.set_link(&n, true);
            }
        }
        for t in std::mem::take(&mut self.journal.taken) {
            if let Err(e) = self.sys.hand_back(&t.ifname, &t.manager) {
                self.note(format!("handing {} back to {}: {e}", t.ifname, t.manager.label()));
            }
        }
        if self.plan.take().is_some() {
            self.note("stopped: everything removed, cards handed back");
        }
        let _ = self.sys.remove_file(JOURNAL);
    }

    /// Keep a pending firewall/routing change.
    pub fn confirm(&mut self, id: &str, uid: u32) -> Result<(), String> {
        match &self.pending {
            Some(p) if p.id == id && (p.uid == uid || uid == 0) => {
                self.pending = None;
                self.note(format!("change {id} confirmed"));
                Ok(())
            }
            Some(p) if p.id == id => Err("only the user who applied the change may confirm it".into()),
            _ => Err(format!("no pending change {id} (it may have been reverted)")),
        }
    }

    /// Revert the firewall and routing to before the pending change.
    fn revert(&mut self) {
        let Some(p) = self.pending.take() else { return };
        self.note(format!("change {} not confirmed in time: reverting firewall and routing", p.id));
        let r = match &p.prev_nft {
            Some(v) => self.sys.nft(v, false),
            None => self.sys.nft(&firewall::remove(), false),
        };
        if let Err(e) = r {
            self.note(format!("reverting the firewall: {e}"));
        }
        self.journal.nft = p.prev_nft.is_some();
        for r in std::mem::take(&mut self.routes) {
            if r.installed {
                let _ = self.sys.del_route(&r.op, r.gw);
            }
        }
        for r in std::mem::take(&mut self.rules) {
            let _ = self.sys.del_rule(&r);
        }
        self.routes = p.prev_routes.into_iter().map(|op| RouteState { op, gw: None, installed: false }).collect();
        self.install_routes();
        for r in p.prev_rules {
            if self.sys.add_rule(&r).is_ok() {
                self.rules.push(r);
            }
        }
        // the plan now records the firewall that runs, so that the next apply
        // puts the wanted one in again
        if let Some(plan) = &mut self.plan {
            plan.nft = p.prev_nft.unwrap_or(serde_json::Value::Null);
        }
        self.save_journal();
    }

    /// Supervision and timers; call a few times a second.
    pub fn tick(&mut self) {
        let now = self.sys.now_ms();
        if self.pending.as_ref().is_some_and(|p| now >= p.deadline_ms) {
            self.revert();
        }
        let ids: Vec<String> = self.units.keys().cloned().collect();
        for id in ids {
            let Some(u) = self.units.get(&id).cloned() else { continue };
            if let Some(pid) = u.pid
                && let Some(code) = self.sys.exited(pid)
            {
                let mut s = u.clone();
                s.pid = None;
                s.running = false;
                s.exits_ms.retain(|t| now.saturating_sub(*t) < RESTART_WINDOW_MS);
                s.exits_ms.push(now);
                if s.exits_ms.len() > RESTART_DELAYS_MS.len() {
                    s.failed = true;
                    self.note(format!("{id} exited (status {code}) {} times in 2 minutes: given up", s.exits_ms.len()));
                } else {
                    let delay = RESTART_DELAYS_MS[s.exits_ms.len() - 1];
                    s.next_start_ms = Some(now + delay);
                    self.note(format!("{id} exited (status {code}): restart in {} s", delay / 1000));
                }
                self.units.insert(id.clone(), s);
                self.save_journal();
                continue;
            }
            if !u.running
                && !u.failed
                && u.next_start_ms.is_some_and(|t| now >= t)
                && let Some(def) = self.unit_defs.get(&id).cloned()
            {
                let dir = Self::unit_dir(&id);
                match self.sys.spawn(&def, &dir) {
                    Ok(pid) => {
                        if let Some(s) = self.units.get_mut(&id) {
                            s.pid = Some(pid);
                            s.running = true;
                            s.restarts += 1;
                            s.next_start_ms = None;
                        }
                        self.note(format!("restarted {id} (pid {pid})"));
                        self.save_journal();
                    }
                    Err(e) => {
                        if let Some(s) = self.units.get_mut(&id) {
                            s.failed = true;
                        }
                        self.note(format!("restarting {id}: {e}"));
                    }
                }
            }
        }
        // a lease (and so a gateway) may come or change: every 2 s
        if now.saturating_sub(self.routes_checked_ms) >= 2000
            && self.routes.iter().any(|r| !r.installed || matches!(r.op.gateway, Gateway::FromMain))
        {
            self.routes_checked_ms = now;
            self.install_routes();
        }
    }

    /// After a crash: remove what a journal lists and everything of ours
    /// that is left (routes, rules, the nft table), hand the cards back.
    pub fn cleanup_from_journal(&mut self) {
        let text = match self.sys.read_file(JOURNAL) {
            Ok(Some(t)) => t,
            _ => {
                let _ = self.sys.flush_ours();
                return;
            }
        };
        let Ok(j) = serde_json::from_str::<Journal>(&text) else {
            self.note("the journal does not parse: removing what can be found");
            let _ = self.sys.flush_ours();
            let _ = self.sys.nft(&firewall::remove(), false);
            let _ = self.sys.remove_file(JOURNAL);
            return;
        };
        self.note(format!("cleaning up after a previous run ({})", j.profile.as_deref().unwrap_or("no profile")));
        for (unit, program, pid) in &j.children {
            if self.sys.exited(*pid).is_none() && crate::real::pid_is(*pid, program) {
                let _ = self.sys.stop(*pid, STOP_GRACE);
                self.note(format!("stopped the leftover {unit} (pid {pid})"));
            }
        }
        self.journal = j;
        self.journal.children.clear();
        self.stop_all();
    }

    /// The JSON status (no secrets).
    pub fn status_value(&mut self) -> serde_json::Value {
        let pending = self.pending();
        let plan = self.plan.as_ref();
        serde_json::json!({
            "profile": plan.map(|p| p.profile.clone()),
            "units": self.units.values().collect::<Vec<_>>(),
            "interfaces": plan.map(|p| p.interfaces.iter().map(|i| serde_json::json!({
                "name": i.name, "phy": i.phy, "type": i.iftype.label(), "network": i.network, "ssid": i.ssid
            })).collect::<Vec<_>>()).unwrap_or_default(),
            "networks": plan.map(|p| p.networks.clone()).unwrap_or_default(),
            "zones": plan.map(|p| p.zones.clone()).unwrap_or_default(),
            "pending_confirmation": pending.map(|(id, s)| serde_json::json!({"id": id, "seconds_left": s})),
            "taken_over": self.journal.taken,
            "routes_waiting": self.routes.iter().filter(|r| !r.installed).map(|r| r.op.dev.clone()).collect::<Vec<_>>(),
        })
    }
}

/// The log lines of programs and the helper, redacted.
pub fn tail(log: &Arc<Mutex<Log>>, since: u64) -> (u64, Vec<String>) {
    log.lock().map(|l| l.since(since)).unwrap_or((since, Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeSystem;
    use axross_wifi_core::fixtures;
    use axross_wifi_core::profile::Profile;

    fn secrets() -> axross_wifi_core::profile::Secrets {
        let mut s = fixtures::secrets();
        s.0.insert("lab-sae".into(), "lab sae password".into());
        s
    }

    fn plan_for(p: &Profile) -> Plan {
        axross_wifi_core::plan::plan(p, Some(&secrets()), &fixtures::caps3(), &fixtures::host(), &[])
    }

    fn executor() -> Executor<FakeSystem> {
        let mut fake = FakeSystem { caps: fixtures::caps3(), host: fixtures::host(), ..FakeSystem::default() };
        fake.links.insert("wlan1".into(), true);
        fake.links.insert("wlan2".into(), true);
        fake.gateways.insert("axw1s0".into(), "192.168.50.1".parse().unwrap());
        Executor::new(fake, Arc::new(Mutex::new(Log::new(false))))
    }

    #[test]
    fn apply_in_order_and_confirm_or_revert() {
        let mut ex = executor();
        let p = Profile::from_toml(fixtures::PROFILE).unwrap();
        let id = ex.apply(plan_for(&p), 1000, true).unwrap().expect("firewall changed: confirmation");
        let f = &ex.sys;
        let at = |s: &str| f.index(s).unwrap_or_else(|| panic!("no {s} in {:#?}", f.ops));
        assert!(at("write /run/udev/rules.d/00-axross-wifi.rules") < at("new_interface axw0a0"));
        assert!(at("release wlan1 NetworkManager") < at("new_interface axw0a0"));
        assert!(at("set_link wlan1 down") < at("new_interface axw0a0"));
        assert!(at("new_interface axw0a0") < at("spawn hostapd-r1"));
        assert!(at("spawn hostapd-r1") < at("add_addr axw0a0"));
        assert!(at("nft check") < at("nft apply"));
        assert!(at("nft apply") < at("spawn dnsmasq-axw0a0"));
        assert!(at("add_rule") > at("nft apply"));
        // the AP interface is made as a station (hostapd switches it)
        assert!(f.has("new_interface axw0a0 phy1 managed"));
        // hostapd's second BSS is hostapd's to create
        assert!(!f.has("new_interface axw0a1"));
        // secrets only in 0600 files
        for (path, (content, mode)) in &f.files {
            if content.contains("lab sae password") {
                assert_eq!(*mode, 0o600, "{path}");
            }
        }
        // the station's route waited for its gateway and got it
        assert!(f.routes.iter().any(|r| r.contains("dev axw1s0 via Some(192.168.50.1)")), "{:?}", f.routes);
        // another user cannot confirm; after the deadline it is reverted
        assert!(ex.confirm(&id, 1001).is_err());
        ex.sys.now += 31_000;
        ex.tick();
        assert!(ex.sys.nft_table.is_none(), "reverted to no table");
        assert!(ex.sys.rules.is_empty());
        // applying again puts the firewall back (the plan remembers the revert)
        let id2 = ex.apply(plan_for(&p), 1000, true).unwrap().unwrap();
        assert!(ex.sys.nft_table.is_some());
        ex.confirm(&id2, 1000).unwrap();
        ex.sys.now += 60_000;
        ex.tick();
        assert!(ex.sys.nft_table.is_some(), "confirmed: kept");
    }

    #[test]
    fn failure_tears_down_and_hands_back() {
        let mut ex = executor();
        ex.sys.fail_on = Some("spawn hostapd-r1".into());
        let p = Profile::from_toml(fixtures::PROFILE).unwrap();
        let e = ex.apply(plan_for(&p), 1000, true).unwrap_err();
        assert!(e.contains("injected"));
        let f = &ex.sys;
        assert!(f.has("hand_back wlan1 NetworkManager"));
        assert!(f.has("del_interface axw0a0"));
        assert_eq!(f.links.get("wlan1"), Some(&true), "unparked");
        assert!(f.released.is_empty());
        assert!(!f.files.contains_key(JOURNAL));
        assert!(ex.profile().is_none());
    }

    #[test]
    fn reconcile_touches_only_what_changed() {
        let mut ex = executor();
        let mut p = Profile::from_toml(fixtures::PROFILE).unwrap();
        ex.apply(plan_for(&p), 1000, false).unwrap();
        let before = ex.sys.ops.len();
        // the station goes; the APs on r1 stay as they are
        p.networks.retain(|n| n.id != "uplink");
        p.policies.retain(|x| x.to != "wan2");
        ex.apply(plan_for(&p), 1000, false).unwrap();
        let new_ops = &ex.sys.ops[before..];
        assert!(new_ops.iter().any(|o| o.starts_with("del_interface axw1s0")), "{new_ops:#?}");
        assert!(!new_ops.iter().any(|o| o.starts_with("spawn hostapd-r1")), "hostapd untouched: {new_ops:#?}");
        assert!(!new_ops.iter().any(|o| o.starts_with("new_interface axw0a0")));
        assert!(
            new_ops.iter().any(|o| o.starts_with("hand_back") || o.starts_with("set_link wlan2 up")),
            "r2 handed back"
        );
        ex.stop_all();
        assert!(ex.sys.sysctls.values().all(|v| v == "0"), "sysctls restored: {:?}", ex.sys.sysctls);
    }

    #[test]
    fn supervision_restarts_then_gives_up() {
        let mut ex = executor();
        let p = Profile::from_toml(fixtures::PROFILE).unwrap();
        ex.apply(plan_for(&p), 1000, false).unwrap();
        for round in 0..6 {
            let pid = ex
                .units()
                .iter()
                .find(|u| u.id == "dnsmasq-axw0a0")
                .and_then(|u| u.pid)
                .unwrap_or_else(|| panic!("round {round}: not running"));
            ex.sys.procs.insert(pid, Some(1));
            ex.tick();
            let u = ex.units().into_iter().find(|u| u.id == "dnsmasq-axw0a0").unwrap();
            if round == 5 {
                assert!(u.failed, "given up after 6 exits in 2 minutes");
                break;
            }
            assert!(!u.running);
            ex.sys.now += 20_000;
            ex.tick();
            assert!(ex.units().iter().any(|u| u.id == "dnsmasq-axw0a0" && u.running), "round {round}");
        }
    }

    #[test]
    fn crash_cleanup_from_journal() {
        let mut ex = executor();
        let p = Profile::from_toml(fixtures::PROFILE).unwrap();
        ex.apply(plan_for(&p), 1000, false).unwrap();
        // a new helper finds the journal of the old one
        let journal = ex.sys.files.get(JOURNAL).cloned().unwrap();
        let mut fresh = executor();
        fresh.sys.files.insert(JOURNAL.into(), journal);
        fresh.cleanup_from_journal();
        let f = &fresh.sys;
        assert!(f.has("del_interface axw0a0"));
        assert!(f.has("del_interface axw1s0"));
        assert!(f.has("hand_back wlan1 NetworkManager"));
        assert!(f.has("flush_ours"));
        assert!(f.has("nft apply 2"), "the table removed: {:#?}", f.ops);
        assert!(!f.files.contains_key(JOURNAL));
    }

    #[test]
    fn plans_with_errors_are_refused() {
        let mut ex = executor();
        let p = Profile::from_toml(fixtures::PROFILE).unwrap();
        let plan =
            axross_wifi_core::plan::plan(&p, Some(&fixtures::secrets()), &fixtures::caps3(), &fixtures::host(), &[]);
        assert!(ex.apply(plan, 1000, false).unwrap_err().contains("errors"));
        assert!(ex.sys.ops.is_empty(), "nothing touched");
    }
}
