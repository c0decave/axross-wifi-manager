//! The executor: brings the machine from what runs to what a plan says
//! (docs/DESIGN.md § 3.5), supervises the programs, keeps a journal for
//! crash cleanup (§ 1.4), and keeps a change only when it is confirmed in
//! time (§ 5.4).
//!
//! Keep or revert covers the **whole** change: an unconfirmed apply is
//! reverted to the last confirmed state exactly (networks, addresses,
//! forwarding, firewall, routes, taken cards), or torn down to nothing with
//! the cards handed back when nothing was confirmed before. A second apply
//! inside the window keeps the same revert target. A failing step reverts
//! the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axross_wifi_core::caps::IfType;
use axross_wifi_core::firewall;
use axross_wifi_core::net::{IfAddr, is_own_ifname, valid_ifname};
use axross_wifi_core::plan::{CreatedBy, Gateway, JoinKind, JoinPlan, Plan, RUN_DIR, Ready, Takeover, Unit, UnitKind};
use serde::{Deserialize, Serialize};

use crate::log::Log;
use crate::system::{Pid, RouteOp, RuleOp, System};

pub const JOURNAL: &str = "/run/axross-wifi/state.json";
/// The cards taken over and parked, kept apart from the journal.
pub const CARDS: &str = "/run/axross-wifi/cards.json";
const RESTART_DELAYS_MS: [u64; 5] = [1000, 2000, 4000, 8000, 16000];
const RESTART_WINDOW_MS: u64 = 120_000;
const STOP_GRACE: Duration = Duration::from_secs(5);
const V6_ALL_FORWARDING: &str = "net/ipv6/conf/all/forwarding";
/// A change that takes the uplink or a remote session's card can be kept
/// only this long after it was applied: by then a keystroke through the
/// session proves it survived (an `up --yes` cannot keep it at once).
pub const RISK_CONFIRM_AFTER_MS: u64 = 5_000;

/// What the journal keeps (no secrets).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Journal {
    pub profile: Option<String>,
    pub ifaces: Vec<String>,
    pub parked: Vec<(String, bool)>,
    pub taken: Vec<Takeover>,
    /// key -> the value before us
    pub sysctls: BTreeMap<String, String>,
    /// The global `net.ipv4.ip_forward` when the first system interface's
    /// forwarding was journaled: if someone switched it on since (Docker,
    /// libvirt, a VPN server starting after us), their forwarding is not
    /// switched off again with ours.
    #[serde(default)]
    pub ip_forward: Option<String>,
    pub nft: bool,
    #[serde(default)]
    pub nft_bridge: bool,
    pub runtime_files: Vec<String>,
    /// What each runtime file holds as we wrote it (a hash): a failed
    /// apply's rewrite is put back by comparing with this, not with a plan.
    #[serde(default)]
    pub runtime_hashes: BTreeMap<String, u64>,
    /// Bridges we made, and the wired port we put into each.
    #[serde(default)]
    pub bridges: Vec<(String, Option<String>)>,
    /// A wired port's state before it went into our bridge: was it up.
    #[serde(default)]
    pub ports: Vec<(String, bool)>,
    /// unit id, program, pid, the process's start time (`/proc/PID/stat`
    /// field 22: a reused pid has another one)
    pub children: Vec<(String, String, Pid, u64)>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct UnitState {
    pub id: String,
    pub kind: UnitKind,
    #[serde(skip)]
    pub hash: u64,
    pub pid: Option<Pid>,
    #[serde(skip)]
    pub started: u64,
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
    /// Interfaces of the uplink or a remote session this change takes.
    risk: Vec<String>,
    applied_ms: u64,
}

/// A route whose gateway may come later (a DHCP lease).
#[derive(Clone, Debug, PartialEq)]
struct RouteState {
    op: RouteOp,
    gw: Option<IpAddr>,
    installed: bool,
}

pub struct Executor<S: System> {
    pub sys: S,
    pub log: Arc<Mutex<Log>>,
    /// What runs.
    plan: Option<Plan>,
    /// The last confirmed state (the revert target); `None`: nothing was
    /// confirmed, a revert tears everything down.
    confirmed: Option<Plan>,
    /// The worker's mark of the profile being applied, of the one running and
    /// of the confirmed one: tells whether the boot profile is what stands.
    tag: Option<u64>,
    plan_tag: Option<u64>,
    confirmed_tag: Option<u64>,
    units: BTreeMap<String, UnitState>,
    unit_defs: BTreeMap<String, Unit>,
    journal: Journal,
    /// The interfaces of ours as they were really made (radio, type,
    /// address, mode): what a later plan is compared with, also after an
    /// apply that failed half-way.
    made: BTreeMap<String, IfaceSpec>,
    routes: Vec<RouteState>,
    rules: Vec<RuleOp>,
    joins: Vec<JoinPlan>,
    addrs: Vec<(String, IfAddr)>,
    /// The ruleset that was applied (the plan's plus the guards).
    applied_nft: Option<serde_json::Value>,
    pending: Option<Pending>,
    counter: u64,
    /// When the routes waiting for a gateway were last looked at.
    routes_checked_ms: u64,
    uplinks_checked: u64,
    /// Wi-Fi uplinks taken down because of a hostile lease, and why.
    refused_uplinks: BTreeMap<String, String>,
    /// What the uplink sets hold now.
    uplink_nets: (Vec<axross_wifi_core::net::V4Net>, Vec<axross_wifi_core::net::V6Net>),
    /// Set from a signal: give up waiting (a long apply ends early, so
    /// that a stop does not end in SIGKILL).
    pub abort: Arc<std::sync::atomic::AtomicBool>,
}

fn content_hash(s: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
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

/// Two plans are the same change when they serialize alike (secrets are in
/// the generated files, so a new passphrase is a change too).
fn fingerprint(p: &Plan) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(p).unwrap_or_default().hash(&mut h);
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

/// How an interface of ours was made.
#[derive(Clone, Debug, PartialEq)]
struct IfaceSpec {
    phy: u32,
    iftype: IfType,
    mac: Option<String>,
    four_addr: bool,
}

fn iface_spec(i: &axross_wifi_core::plan::IfacePlan) -> IfaceSpec {
    IfaceSpec { phy: i.phy, iftype: i.iftype, mac: i.mac.clone(), four_addr: i.four_addr }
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
            confirmed: None,
            tag: None,
            plan_tag: None,
            confirmed_tag: None,
            units: BTreeMap::new(),
            unit_defs: BTreeMap::new(),
            journal: Journal::default(),
            made: BTreeMap::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            joins: Vec::new(),
            addrs: Vec::new(),
            applied_nft: None,
            pending: None,
            counter: 0,
            routes_checked_ms: 0,
            uplinks_checked: 0,
            refused_uplinks: BTreeMap::new(),
            uplink_nets: (Vec::new(), Vec::new()),
            abort: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// A line of the worker's for the helper's log.
    pub fn log_line(&self, line: &str) {
        self.note(line);
    }

    fn note(&self, line: impl Into<String>) {
        if let Ok(mut l) = self.log.lock() {
            l.push("helper", &line.into());
        }
    }

    pub fn profile(&self) -> Option<&str> {
        self.plan.as_ref().map(|p| p.profile.as_str())
    }

    /// Mark the next apply with the profile it comes from.
    pub fn set_tag(&mut self, tag: u64) {
        self.tag = Some(tag);
    }

    /// The mark of the confirmed state.
    pub fn confirmed_tag(&self) -> Option<u64> {
        self.confirmed.as_ref().and(self.confirmed_tag)
    }

    pub fn plan(&self) -> Option<&Plan> {
        self.plan.as_ref()
    }

    #[cfg(test)]
    pub fn units(&self) -> Vec<UnitState> {
        self.units.values().cloned().collect()
    }

    /// The phys the running plan has taken (a survey may make a temporary
    /// interface only on these).
    pub fn owned_phys(&self) -> Vec<u32> {
        self.plan.as_ref().map(|p| p.radios.iter().map(|r| r.phy).collect()).unwrap_or_default()
    }

    /// The phys that run an access point, mesh or IBSS of ours (a scan
    /// would take them off their channel).
    pub fn beaconing_phys(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self
            .plan
            .as_ref()
            .map(|p| {
                p.interfaces
                    .iter()
                    .filter(|i| matches!(i.iftype, IfType::Ap | IfType::MeshPoint | IfType::Adhoc))
                    .map(|i| i.phy)
                    .collect()
            })
            .unwrap_or_default();
        v.sort_unstable();
        v.dedup();
        v
    }

    pub fn pending(&mut self) -> Option<(String, u64)> {
        let now = self.sys.now_ms();
        self.pending.as_ref().map(|p| (p.id.clone(), p.deadline_ms.saturating_sub(now).div_ceil(1000)))
    }

    fn save_journal(&mut self) {
        self.journal.profile = self.plan.as_ref().map(|p| p.profile.clone());
        self.journal.children = self
            .units
            .values()
            .filter_map(|u| u.pid.map(|pid| (u.id.clone(), u.kind.program().to_string(), pid, u.started)))
            .collect();
        let text = serde_json::to_string_pretty(&self.journal).unwrap_or_default();
        if let Err(e) = self.sys.write_file(JOURNAL, &text, 0o600) {
            self.note(format!("could not write the journal: {e}"));
        }
        // a second, small journal of the cards: they come back also when the
        // main one cannot be read
        let cards = serde_json::json!({"taken": self.journal.taken, "parked": self.journal.parked}).to_string();
        let _ = self.sys.write_file(CARDS, &cards, 0o600);
    }

    /// Bring the machine to `plan`. With `confirm`, the change must be
    /// confirmed within the plan's time or it is reverted; the confirmation
    /// id is returned (none when nothing changed).
    pub fn apply(&mut self, plan: Plan, uid: u32, confirm: bool) -> Result<Option<String>, String> {
        self.apply_as(plan, uid, confirm, false)
    }

    /// The autostart at boot: nobody is there to confirm, so the stored
    /// profile may take what it explicitly allows (`allow_uplink_takeover`,
    /// `force_session_takeover`; docs/DESIGN.md § 7.3).
    pub fn apply_unattended(&mut self, plan: Plan) -> Result<Option<String>, String> {
        self.apply_as(plan, 0, false, true)
    }

    fn apply_as(&mut self, plan: Plan, uid: u32, confirm: bool, unattended: bool) -> Result<Option<String>, String> {
        if plan.has_errors() {
            let errs: Vec<String> = plan.errors().map(|d| format!("{}: {}", d.subject, d.message)).collect();
            return Err(format!("the plan has errors: {}", errs.join("; ")));
        }
        // the risk of this plan, and that of a pending change whose card
        // this plan still takes (once taken, the card no longer shows the
        // session, so a re-plan alone would not see it)
        let taken_now: Vec<String> = plan
            .radios
            .iter()
            .flat_map(|r| r.takeovers.iter().map(|t| t.ifname.clone()).chain(r.park.iter().cloned()))
            .collect();
        let mut risk = plan.session_risk.clone();
        if let Some(p) = &self.pending {
            for r in &p.risk {
                if taken_now.contains(r) && !risk.contains(r) {
                    risk.push(r.clone());
                }
            }
        }
        if !confirm && !unattended && !risk.is_empty() {
            return Err(format!(
                "this profile takes {} (the uplink or a remote session): it is applied only with the keep-or-revert confirmation",
                risk.join(", ")
            ));
        }
        if let Ok(mut l) = self.log.lock() {
            let mut s = plan.secret_values();
            if let Some(c) = &self.confirmed {
                s.extend(c.secret_values());
            }
            l.set_secrets(s);
        }
        self.note(format!("applying profile {}", plan.profile));
        if let Err(e) = self.reconcile(&plan) {
            self.note(format!("apply failed: {e}; going back to the last confirmed state"));
            self.pending = None;
            self.back_to_confirmed();
            return Err(e);
        }
        let changed = self.confirmed.as_ref().map(fingerprint) != Some(fingerprint(&plan));
        self.plan = Some(plan);
        self.plan_tag = self.tag;
        if confirm && changed {
            self.counter += 1;
            let id = format!("c{}-{}", self.sys.now_ms(), self.counter);
            let secs = self.plan.as_ref().map(|p| p.confirm_seconds).unwrap_or(30);
            // a second apply inside the window keeps the revert target: the
            // last confirmed state, never the unconfirmed one before it
            if let Some(p) = &self.pending {
                self.note(format!("the unconfirmed change {} is replaced", p.id));
            }
            let now = self.sys.now_ms();
            let deadline_ms = now + secs as u64 * 1000;
            self.pending = Some(Pending { id: id.clone(), uid, deadline_ms, risk, applied_ms: now });
            self.save_journal();
            self.note(format!("confirm {id} within {secs} s, or everything goes back to the last confirmed state"));
            Ok(Some(id))
        } else {
            self.pending = None;
            self.confirmed = self.plan.clone();
            self.confirmed_tag = self.plan_tag;
            self.save_journal();
            Ok(None)
        }
    }

    /// Keep the pending change.
    pub fn confirm(&mut self, id: &str, uid: u32) -> Result<(), String> {
        self.check_pending(id, uid)?;
        let now = self.sys.now_ms();
        if let Some(p) = &self.pending
            && !p.risk.is_empty()
            && now < p.applied_ms + RISK_CONFIRM_AFTER_MS
        {
            return Err(format!(
                "too early: this change takes {} (the uplink or a remote session); keep it only once you can tell that your connection survived (in {} s)",
                p.risk.join(", "),
                (p.applied_ms + RISK_CONFIRM_AFTER_MS - now).div_ceil(1000)
            ));
        }
        self.pending = None;
        self.confirmed = self.plan.clone();
        self.confirmed_tag = self.plan_tag;
        self.note(format!("change {id} confirmed"));
        Ok(())
    }

    /// Revert the pending change now (the GUI's "Revert now").
    pub fn revert_now(&mut self, id: &str, uid: u32) -> Result<(), String> {
        self.check_pending(id, uid)?;
        self.note(format!("change {id} reverted on request"));
        self.pending = None;
        self.back_to_confirmed();
        Ok(())
    }

    fn check_pending(&self, id: &str, uid: u32) -> Result<(), String> {
        match &self.pending {
            Some(p) if p.id == id && (p.uid == uid || uid == 0) => Ok(()),
            Some(p) if p.id == id => Err("only the user who applied the change may confirm or revert it".into()),
            _ => Err(format!("no pending change {id} (it may have been reverted)")),
        }
    }

    /// Back to the last confirmed state, or to nothing (cards handed back).
    fn back_to_confirmed(&mut self) {
        match self.confirmed.clone() {
            Some(c) => match self.reconcile(&c) {
                Ok(()) => {
                    self.plan = Some(c);
                    self.plan_tag = self.confirmed_tag;
                    self.save_journal();
                    self.note("back to the last confirmed state");
                }
                Err(e) => {
                    self.note(format!("the last confirmed state could not be restored ({e}): tearing down"));
                    self.confirmed = None;
                    self.stop_all();
                }
            },
            None => self.stop_all(),
        }
    }

    fn reconcile(&mut self, plan: &Plan) -> Result<(), String> {
        let old = self.plan.clone();
        // a refused uplink gets a new chance with a new apply
        self.refused_uplinks.clear();
        let want_units: BTreeMap<String, (u64, &Unit)> =
            plan.units.iter().map(|u| (u.id.clone(), (unit_hash(u), u))).collect();
        let want_ifaces: Vec<&axross_wifi_core::plan::IfacePlan> =
            plan.interfaces.iter().filter(|i| i.created_by == CreatedBy::Helper).collect();
        let want_names: BTreeSet<String> = want_ifaces.iter().map(|i| i.name.clone()).collect();
        // interfaces whose phy, type, address or mode changed are made anew:
        // compared with how each was really made, not with the plan that
        // ran before (an apply that failed after remaking one leaves it in
        // the failed plan's shape; one whose making failed has no entry)
        let remade: BTreeSet<String> = want_ifaces
            .iter()
            .filter(|w| self.journal.ifaces.contains(&w.name) && self.made.get(&w.name) != Some(&iface_spec(w)))
            .map(|w| w.name.clone())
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
        // 3. interfaces and bridges that go
        for name in &gone_ifaces {
            self.sys.del_interface(name)?;
            self.journal.ifaces.retain(|n| n != name);
            self.made.remove(name);
            // its addresses and routes went with it: one made anew under
            // the same name gets them again
            self.addrs.retain(|(i, _)| i != name);
            for r in self.routes.iter_mut().filter(|r| r.op.dev == *name) {
                r.installed = false;
                r.gw = None;
            }
            self.note(format!("deleted interface {name}"));
        }
        let want_bridges: Vec<(String, Option<String>)> =
            plan.bridges.iter().filter(|b| b.create).map(|b| (b.name.clone(), b.port.clone())).collect();
        for (b, port) in self.journal.bridges.clone() {
            if !want_bridges.contains(&(b.clone(), port.clone())) {
                if let Some(p) = &port {
                    self.release_port(p, &b);
                }
                let _ = self.sys.del_bridge(&b);
                self.journal.bridges.retain(|x| x.0 != b);
                self.note(format!("removed bridge {b}"));
            }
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
        let want_taken: Vec<Takeover> = plan
            .radios
            .iter()
            .flat_map(|r| r.takeovers.iter().cloned())
            .chain(plan.bridges.iter().flat_map(|b| b.takeovers.iter().cloned()))
            .collect();
        let back: Vec<Takeover> = self.journal.taken.iter().filter(|t| !want_taken.contains(t)).cloned().collect();
        for t in back {
            if let Err(e) = self.sys.hand_back(&t) {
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
            let h = content_hash(&f.content);
            if self.journal.runtime_hashes.get(&f.path) != Some(&h) || !self.journal.runtime_files.contains(&f.path) {
                let dir = f.path.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
                self.sys.make_dir(&dir)?;
                if !self.journal.runtime_files.contains(&f.path) {
                    self.journal.runtime_files.push(f.path.clone());
                    self.save_journal();
                }
                self.sys.write_file(&f.path, &f.content, 0o644)?;
                self.journal.runtime_hashes.insert(f.path.clone(), h);
                self.save_journal();
                files_changed = true;
            }
        }
        for p in self.journal.runtime_files.clone() {
            if !want_files.contains(&p) {
                let _ = self.sys.remove_file(&p);
                self.journal.runtime_files.retain(|x| *x != p);
                self.journal.runtime_hashes.remove(&p);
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
                // journal first: a crash in between still hands it back
                self.journal.taken.push(t.clone());
                self.save_journal();
                if let Err(e) = self.sys.release(&t) {
                    self.journal.taken.retain(|x| *x != t);
                    return Err(format!("releasing {} from {}: {e}", t.ifname, t.manager.label()));
                }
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
        // 6b. sysctls (decided and journaled now, written at step 11): the
        // plan's, and for IPv6 forwarding the global switch
        // with router advertisements kept on every interface that took them
        let mut want_sysctl: BTreeMap<String, String> =
            plan.sysctls.iter().map(|s| (s.key.clone(), s.value.clone())).collect();
        if plan.ipv6_forwarding {
            for (ifname, v) in self.sys.accept_ra() {
                // never ours: our interfaces take no router advertisements
                if is_own_ifname(&ifname) {
                    continue;
                }
                let key = format!("net/ipv6/conf/{ifname}/accept_ra");
                if v.trim() == "1" || self.journal.sysctls.contains_key(&key) {
                    want_sysctl.insert(key, "2".into());
                }
            }
            want_sysctl.insert(V6_ALL_FORWARDING.into(), "1".into());
        }
        // (the global switch goes back first, then what it protected)
        let mut back_keys: Vec<String> =
            self.journal.sysctls.keys().filter(|k| !want_sysctl.contains_key(*k)).cloned().collect();
        back_keys.sort_by_key(|k| *k != V6_ALL_FORWARDING);
        for k in back_keys {
            if let Some(v) = self.journal.sysctls.get(&k).cloned() {
                self.restore_sysctl(&k, &v);
                self.journal.sysctls.remove(&k);
            }
        }
        if !self.journal.sysctls.keys().any(|k| is_system_v4_forwarding(k)) {
            self.journal.ip_forward = None;
        }
        for k in want_sysctl.keys() {
            // the old value is in the journal before anything changes
            if !self.journal.sysctls.contains_key(k) {
                let old_v = match self.sys.sysctl_get(k) {
                    Ok(v) => v,
                    // (an interface of ours that step 7 has yet to make: its
                    // sysctls appear with it; off is where it starts from)
                    Err(_) if sysctl_ifname(k).is_some_and(is_own_ifname) => "0".into(),
                    Err(e) => return Err(e),
                };
                if is_system_v4_forwarding(k) && self.journal.ip_forward.is_none() {
                    self.journal.ip_forward = self.sys.ip_forward();
                }
                self.journal.sysctls.insert(k.clone(), old_v);
            }
        }
        self.save_journal();
        // 6c. firewall, before any interface of ours comes up (its input chain
        // drops router advertisements and redirects from them from the
        // first frame): the plan's table plus the guards for interfaces that
        // were not routers before us
        let ours = firewall::ours(plan);
        let v4_guard: Vec<String> = self
            .journal
            .sysctls
            .iter()
            .filter(|(k, old)| old.trim() == "0" && k.starts_with("net/ipv4/conf/") && k.ends_with("/forwarding"))
            .filter_map(|(k, _)| k.split('/').nth(3).map(str::to_string))
            .filter(|i| !is_own_ifname(i) && valid_ifname(i))
            .collect();
        let v6_guard =
            plan.ipv6_forwarding && self.journal.sysctls.get(V6_ALL_FORWARDING).is_some_and(|v| v.trim() == "0");
        let mut ruleset = plan.nft.clone();
        if let Some(a) = ruleset.get_mut("nftables").and_then(|v| v.as_array_mut()) {
            a.extend(firewall::guard_rules(&v4_guard, v6_guard, &ours, &plan.host_bridges));
        }
        if self.applied_nft.as_ref() != Some(&ruleset) || !self.journal.nft {
            if !firewall::only_our_table(&ruleset) {
                return Err("internal: the ruleset touches more than our tables".into());
            }
            self.sys.nft(&ruleset, true)?;
            self.journal.nft = true;
            let bridge = firewall::has_bridge_table(&ruleset);
            self.journal.nft_bridge |= bridge;
            self.save_journal();
            self.sys.nft(&ruleset, false)?;
            if !bridge && self.journal.nft_bridge {
                let _ = self.sys.nft(&firewall::remove_bridge(), false);
                self.journal.nft_bridge = false;
            }
            self.applied_nft = Some(ruleset);
            self.uplink_nets = (Vec::new(), Vec::new());
            self.save_journal();
            self.note("firewall table inet axross_wifi applied");
        }
        // 7. bridges of ours, then interfaces
        for (b, port) in &want_bridges {
            if !self.journal.bridges.iter().any(|x| x.0 == *b) {
                if !b.starts_with("axwbr") {
                    return Err(format!("refusing to make the bridge {b}: not one of ours"));
                }
                if let Some(p) = port {
                    let was_up = self.sys.link_up(p)?.unwrap_or(false);
                    self.journal.ports.retain(|(x, _)| x != p);
                    self.journal.ports.push((p.clone(), was_up));
                }
                self.journal.bridges.push((b.clone(), port.clone()));
                self.save_journal();
                self.sys.new_bridge(b)?;
                self.quiet_ra(b);
                if let Some(p) = port {
                    if let Some(m) = self.sys.master_of(p) {
                        return Err(format!("{p} went into {m} meanwhile: not taking it"));
                    }
                    self.sys.set_master(p, Some(b))?;
                    self.sys.set_link(p, true)?;
                }
                self.sys.set_link(b, true)?;
                self.note(format!(
                    "made bridge {b}{}",
                    port.as_ref().map(|p| format!(" with {p}")).unwrap_or_default()
                ));
            }
        }
        for i in &want_ifaces {
            if !self.journal.ifaces.contains(&i.name) {
                if !is_own_ifname(&i.name) {
                    return Err(format!("refusing to create {}: not one of ours", i.name));
                }
                self.journal.ifaces.push(i.name.clone());
                self.save_journal();
                self.sys.new_interface(i.phy, &i.name, create_type(i.iftype), i.four_addr)?;
                self.quiet_ra(&i.name);
                if let Some(m) = &i.mac {
                    self.sys.set_mac(&i.name, m)?;
                }
                if i.four_addr
                    && let Some(b) = axross_wifi_core::plan::bridge_of(plan, &i.name)
                {
                    self.sys.set_master(&i.name, Some(&b.name))?;
                }
                self.made.insert(i.name.clone(), iface_spec(i));
                self.note(format!("created interface {} on phy {}", i.name, i.phy));
            }
        }
        // 8. hostapd and wpa_supplicant
        for kind in [UnitKind::Hostapd, UnitKind::WpaSupplicant] {
            for u in plan.units.iter().filter(|u| u.kind == kind) {
                if !self.units.contains_key(&u.id) {
                    self.start_unit(u)?;
                    self.wait_ready(u, plan)?;
                    // the further BSS interfaces hostapd made itself
                    self.quiet_bss(u, plan);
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
        // 10. addresses
        for (i, a) in &want_addrs {
            if !self.addrs.contains(&(i.clone(), *a)) {
                self.sys.set_link(i, true)?;
                self.sys.add_addr(i, a)?;
                self.addrs.push((i.clone(), *a));
            }
        }
        // 11. the sysctls decided at step 6b (accept_ra before the forwarding
        // switch)
        let mut keys: Vec<&String> = want_sysctl.keys().collect();
        // accept_ra before the forwarding switch
        keys.sort_by_key(|k| k.as_str() == V6_ALL_FORWARDING);
        for k in keys {
            let v = &want_sysctl[k];
            self.sys.sysctl(k, v)?;
        }
        self.save_journal();
        // 13. routes and rules
        let want_routes: Vec<RouteOp> = plan.routes.iter().map(route_op).collect();
        let want_rules: Vec<RuleOp> = plan.rules.iter().map(rule_op).collect();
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
        self.plan = Some(plan.clone());
        Ok(())
    }

    /// Install the routes that wait for a gateway.
    fn install_routes(&mut self) {
        let mut log = Vec::new();
        for r in &mut self.routes {
            let gw = match &r.op.gateway {
                Gateway::Fixed(ip) => Some(*ip),
                Gateway::OnLink => None,
                Gateway::FromMain | Gateway::FromLease => {
                    let found = if r.op.gateway == Gateway::FromLease {
                        if self.refused_uplinks.contains_key(&r.op.dev) {
                            continue;
                        }
                        self.sys.lease(&r.op.dev).map(|l| l.and_then(|l| l.router).map(IpAddr::V4))
                    } else {
                        self.sys.gateway_of(&r.op.dev, r.op.v6)
                    };
                    match found {
                        Ok(Some(g)) => Some(g),
                        // no lease (yet, or any more): keep what is there
                        _ => continue,
                    }
                }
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
        if u.id.contains('/') || u.id.starts_with('.') {
            return Err(format!("internal: bad unit id {}", u.id));
        }
        for f in &u.files {
            if f.name.contains('/') || f.name.starts_with('.') || f.name.is_empty() {
                return Err(format!("internal: bad file name {}", f.name));
            }
        }
        self.sys.make_dir(&dir)?;
        for f in &u.files {
            self.sys.write_file(&format!("{dir}/{}", f.name), &f.content, 0o600)?;
        }
        let pid = self.sys.spawn(u, &dir)?;
        let started = crate::real::start_time(pid).unwrap_or(0);
        self.units.insert(
            u.id.clone(),
            UnitState {
                id: u.id.clone(),
                kind: u.kind,
                hash: unit_hash(u),
                pid: Some(pid),
                started,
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
            // a station may have no network in reach yet: it keeps trying
            Ready::WpaConnected => 0,
            Ready::Running => 1_000,
        };
        let start = self.sys.now_ms();
        let pid = self.units.get(&u.id).and_then(|s| s.pid).unwrap_or(0);
        loop {
            // the running uplinks' leases are watched also while an apply
            // waits (hostapd's radar check can take minutes)
            if self.sys.now_ms().saturating_sub(self.uplinks_checked) >= 2000 {
                self.watch_uplinks();
            }
            if self.abort.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(format!("{}: stopping (the helper is asked to end)", u.id));
            }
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
        self.confirmed = None;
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
        if self.journal.nft_bridge {
            let _ = self.sys.nft(&firewall::remove_bridge(), false);
            self.journal.nft_bridge = false;
        }
        self.applied_nft = None;
        // the global IPv6 switch first, then what it protected
        let mut sys: Vec<(String, String)> = std::mem::take(&mut self.journal.sysctls).into_iter().collect();
        sys.sort_by_key(|(k, _)| k != V6_ALL_FORWARDING);
        for (k, v) in sys {
            self.restore_sysctl(&k, &v);
        }
        self.journal.ip_forward = None;
        self.addrs.clear();
        self.made.clear();
        for name in std::mem::take(&mut self.journal.ifaces) {
            if is_own_ifname(&name)
                && let Err(e) = self.sys.del_interface(&name)
            {
                self.note(format!("deleting {name}: {e}"));
            }
        }
        for (b, port) in std::mem::take(&mut self.journal.bridges) {
            if let Some(p) = port.filter(|p| axross_wifi_core::net::valid_system_ifname(p)) {
                self.release_port(&p, &b);
            }
            if b.starts_with("axwbr") {
                let _ = self.sys.del_bridge(&b);
            }
        }
        self.journal.ports.clear();
        let mut reload_networkd = false;
        self.journal.runtime_hashes.clear();
        for p in std::mem::take(&mut self.journal.runtime_files) {
            reload_networkd |= p.starts_with("/run/systemd/network/");
            let _ = self.sys.remove_file(&p);
        }
        let _ = self.sys.reload_udev();
        if reload_networkd {
            let _ = self.sys.reload_networkd();
        }
        for (n, was_up) in std::mem::take(&mut self.journal.parked) {
            if was_up && axross_wifi_core::net::valid_system_ifname(&n) {
                let _ = self.sys.set_link(&n, true);
            }
        }
        for t in std::mem::take(&mut self.journal.taken) {
            if !valid_ifname(&t.ifname) {
                continue;
            }
            if let Err(e) = self.sys.hand_back(&t) {
                self.note(format!("handing {} back to {}: {e}", t.ifname, t.manager.label()));
            }
        }
        if self.plan.take().is_some() {
            self.note("stopped: everything removed, cards handed back");
        }
        let _ = self.sys.remove_file(JOURNAL);
        let _ = self.sys.remove_file(CARDS);
    }

    /// Supervision and timers; call a few times a second.
    pub fn tick(&mut self) {
        let now = self.sys.now_ms();
        if let Some(p) = &self.pending
            && now >= p.deadline_ms
        {
            let id = p.id.clone();
            self.pending = None;
            self.note(format!("change {id} not confirmed in time: going back to the last confirmed state"));
            self.back_to_confirmed();
            return;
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
                        let started = crate::real::start_time(pid).unwrap_or(0);
                        if let Some(s) = self.units.get_mut(&id) {
                            s.pid = Some(pid);
                            s.started = started;
                            s.running = true;
                            s.restarts += 1;
                            s.next_start_ms = None;
                        }
                        self.note(format!("restarted {id} (pid {pid})"));
                        // hostapd makes its further BSS interfaces anew,
                        // with the kernel's defaults
                        if def.kind == UnitKind::Hostapd
                            && let Some(plan) = self.plan.clone()
                        {
                            self.quiet_bss(&def, &plan);
                        }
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
            && self
                .routes
                .iter()
                .any(|r| !r.installed || matches!(r.op.gateway, Gateway::FromMain | Gateway::FromLease))
        {
            self.routes_checked_ms = now;
            self.install_routes();
        }
        if now.saturating_sub(self.uplinks_checked_ms()) >= 2000 {
            self.watch_uplinks();
        }
    }

    /// Put a sysctl back to its value before us. One exception: a system
    /// interface's IPv4 forwarding that was off stays on when the global
    /// `net.ipv4.ip_forward` was off then and is on now. Someone switched
    /// the host's forwarding on meanwhile (that sets every interface's
    /// flag), and writing 0 would cut their traffic through this interface.
    fn restore_sysctl(&mut self, key: &str, old: &str) {
        if old.trim() == "0"
            && is_system_v4_forwarding(key)
            && self.journal.ip_forward.as_deref().map(str::trim) == Some("0")
            && self.sys.ip_forward().as_deref().map(str::trim) == Some("1")
        {
            self.note(format!(
                "{key} stays on: net.ipv4.ip_forward was switched on since (by another program), so forwarding here is no longer ours to switch off"
            ));
            return;
        }
        let _ = self.sys.sysctl(key, old);
    }

    fn uplinks_checked_ms(&self) -> u64 {
        self.uplinks_checked
    }

    /// Our interfaces take no router advertisements and no redirects: a
    /// Wi-Fi client (or an untrusted upstream) must never become the host's
    /// router. They go with the interface, so nothing to journal.
    fn quiet_ra(&mut self, name: &str) {
        for k in
            ["net/ipv6/conf/{}/accept_ra", "net/ipv6/conf/{}/accept_redirects", "net/ipv4/conf/{}/accept_redirects"]
        {
            let key = k.replace("{}", name);
            if let Err(e) = self.sys.sysctl(&key, "0") {
                // (no IPv6 on this host: nothing to switch off)
                self.note(format!("{key}: {e}"));
            }
        }
    }

    /// The further BSS interfaces a hostapd unit made itself: no RAs, no
    /// redirects (after its every start; the RA guard thread does it at
    /// once in the real helper, this is the executor's own step).
    fn quiet_bss(&mut self, u: &Unit, plan: &Plan) {
        let phys: Vec<u32> = plan.interfaces.iter().filter(|i| u.ifaces.contains(&i.name)).map(|i| i.phy).collect();
        let bss: Vec<String> = plan
            .interfaces
            .iter()
            .filter(|i| i.created_by == CreatedBy::Hostapd && phys.contains(&i.phy))
            .map(|i| i.name.clone())
            .collect();
        for i in bss {
            self.quiet_ra(&i);
        }
    }

    /// A wired port out of our bridge, only if it is still in it, and back
    /// to its old link state.
    fn release_port(&mut self, port: &str, bridge: &str) {
        if self.sys.master_of(port).as_deref() == Some(bridge) {
            let _ = self.sys.set_master(port, None);
        }
        if let Some(i) = self.journal.ports.iter().position(|(p, _)| p == port) {
            let (_, was_up) = self.journal.ports.remove(i);
            if !was_up {
                let _ = self.sys.set_link(port, false);
            }
        }
    }

    /// Every 2 s: the Wi-Fi uplinks' leases (a hostile one takes the uplink
    /// down) and the uplinks' own networks in the firewall's sets.
    fn watch_uplinks(&mut self) {
        self.uplinks_checked = self.sys.now_ms();
        let Some(plan) = self.plan.clone() else { return };
        for dev in &plan.dhcp_uplinks {
            if self.refused_uplinks.contains_key(dev) {
                continue;
            }
            if let Ok(Some(l)) = self.sys.lease(dev)
                && let Some(why) = axross_wifi_core::host::lease_problem(
                    &l,
                    &plan.lease_avoid,
                    &plan.tunnel_endpoints,
                    &plan.dns_servers,
                )
            {
                self.refuse_uplink(&plan, dev, &why);
            }
        }
        let Some(applied) = &self.applied_nft else { return };
        let (has4, has6) = firewall::has_uplink_sets(applied);
        if !has4 {
            return;
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for dev in &plan.internet_uplinks {
            if self.refused_uplinks.contains_key(dev) {
                continue;
            }
            for a in self.sys.addrs_of(dev) {
                match a {
                    IfAddr::V4 { addr, len } if !addr.is_loopback() => {
                        v4.push(axross_wifi_core::net::V4Net::containing(addr, len))
                    }
                    IfAddr::V6 { addr, len } if (addr.segments()[0] & 0xffc0) != 0xfe80 => {
                        v6.push(axross_wifi_core::net::V6Net::containing(addr, len))
                    }
                    _ => {}
                }
            }
        }
        v4 = firewall::merge_v4(v4);
        v6 = firewall::merge_v6(v6);
        if (v4.clone(), v6.clone()) != self.uplink_nets {
            let upd = firewall::uplink_sets_update(&v4, &v6, has6);
            if firewall::only_our_table(&upd) && self.sys.nft(&upd, false).is_ok() {
                self.note(format!(
                    "internet only: the uplinks' own networks are {}",
                    v4.iter()
                        .map(|n| n.to_string())
                        .chain(v6.iter().map(|n| n.to_string()))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                self.uplink_nets = (v4, v6);
            }
        }
    }

    /// A Wi-Fi uplink with a hostile lease: its DHCP client stops, its
    /// addresses (and so the routes they made) go; it stays down until the
    /// next apply.
    fn refuse_uplink(&mut self, plan: &Plan, dev: &str, why: &str) {
        self.note(format!("uplink {dev} taken down: {why}"));
        self.refused_uplinks.insert(dev.to_string(), why.to_string());
        let ids: Vec<String> = plan
            .units
            .iter()
            .filter(|u| u.kind == UnitKind::Dhcpcd && u.ifaces.iter().any(|i| i == dev))
            .map(|u| u.id.clone())
            .collect();
        for id in ids {
            self.stop_unit(&id);
        }
        let file = format!("/run/systemd/network/00-axross-wifi-{dev}.network");
        if self.journal.runtime_files.contains(&file) {
            let _ = self.sys.remove_file(&file);
            self.journal.runtime_files.retain(|p| *p != file);
            self.journal.runtime_hashes.remove(&file);
            let _ = self.sys.reload_networkd();
            self.save_journal();
        }
        if is_own_ifname(dev) {
            for a in self.sys.addrs_of(dev) {
                if matches!(a, IfAddr::V4 { .. }) {
                    let _ = self.sys.del_addr(dev, &a);
                }
            }
        }
        for r in self.routes.iter_mut().filter(|r| r.op.dev == dev && r.installed) {
            let _ = self.sys.del_route(&r.op, r.gw);
            r.installed = false;
        }
    }

    /// After a crash: remove what a journal lists and everything of ours
    /// that is left (interfaces, routes, rules, the nft tables), hand the
    /// cards back.
    pub fn cleanup_from_journal(&mut self) {
        let leftovers: Vec<String> =
            self.sys.own_links().into_iter().filter(|n| is_own_ifname(n) && !n.starts_with("axwbr")).collect();
        let text = match self.sys.read_file(JOURNAL) {
            Ok(Some(t)) => Some(t),
            _ => None,
        };
        let Some(mut j) = text.as_deref().and_then(|t| serde_json::from_str::<Journal>(t).ok()) else {
            // no journal (or a broken one): remove whatever of ours can be
            // found by its name
            if text.is_some() {
                self.note("the journal does not parse: removing what can be found");
            }
            self.remove_by_name(leftovers);
            self.cards_back();
            let _ = self.sys.remove_file(JOURNAL);
            return;
        };
        self.note(format!("cleaning up after a previous run ({})", j.profile.as_deref().unwrap_or("no profile")));
        for (unit, program, pid, started) in &j.children {
            if self.sys.exited(*pid).is_none() && crate::real::pid_is(*pid, program, *started) {
                let _ = self.sys.stop(*pid, STOP_GRACE);
                self.note(format!("stopped the leftover {unit} (pid {pid})"));
            }
            // its folder (config, control socket) too: stop_all knows only
            // the units of this run (the real remove_dir takes nothing but
            // a folder right below the run directory)
            let _ = self.sys.remove_dir(&Self::unit_dir(unit));
        }
        // a name from the journal is used only if it is a name
        j.ifaces.retain(|n| is_own_ifname(n));
        for n in leftovers {
            if !j.ifaces.contains(&n) {
                j.ifaces.push(n);
            }
        }
        j.parked.retain(|(n, _)| axross_wifi_core::net::valid_system_ifname(n));
        j.taken.retain(|t| axross_wifi_core::net::valid_system_ifname(&t.ifname));
        j.runtime_files.retain(|p| crate::real::path_allowed(p));
        j.children.clear();
        self.journal = j;
        self.journal.nft = true;
        self.stop_all();
    }

    /// Without a readable journal: the cards of the small cards journal are
    /// handed back and set up again.
    fn cards_back(&mut self) {
        let Some(v) =
            self.sys.read_file(CARDS).ok().flatten().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        else {
            return;
        };
        let taken: Vec<Takeover> = serde_json::from_value(v["taken"].clone()).unwrap_or_default();
        let parked: Vec<(String, bool)> = serde_json::from_value(v["parked"].clone()).unwrap_or_default();
        for (n, was_up) in parked {
            if was_up && axross_wifi_core::net::valid_system_ifname(&n) {
                let _ = self.sys.set_link(&n, true);
            }
        }
        for t in taken.into_iter().filter(|t| axross_wifi_core::net::valid_system_ifname(&t.ifname)) {
            if let Err(e) = self.sys.hand_back(&t) {
                self.note(format!("handing {} back to {}: {e}", t.ifname, t.manager.label()));
            }
        }
        let _ = self.sys.remove_file(CARDS);
    }

    /// Everything of ours found by name: interfaces, bridges (their ports
    /// come free with them), routes and rules, both nft tables, our runtime
    /// files, iwd's drop-in (iwd restarted).
    fn remove_by_name(&mut self, leftovers: Vec<String>) {
        for n in leftovers {
            let _ = self.sys.del_interface(&n);
        }
        for b in self.sys.own_links().into_iter().filter(|n| n.starts_with("axwbr")) {
            let _ = self.sys.del_bridge(&b);
        }
        let _ = self.sys.flush_ours();
        let _ = self.sys.nft(&firewall::remove(), false);
        let _ = self.sys.nft(&firewall::remove_bridge(), false);
        let mut reload_networkd = false;
        let mut reload_udev = false;
        for dir in ["/run/systemd/network", "/run/udev/rules.d"] {
            for p in self.sys.list_dir(dir) {
                let name = p.rsplit('/').next().unwrap_or("");
                if name.starts_with("00-axross-wifi") && crate::real::path_allowed(&p) {
                    let _ = self.sys.remove_file(&p);
                    reload_networkd |= dir.contains("network");
                    reload_udev |= dir.contains("udev");
                }
            }
        }
        if reload_udev {
            let _ = self.sys.reload_udev();
        }
        if reload_networkd {
            let _ = self.sys.reload_networkd();
        }
        if self.sys.read_file(crate::managers::IWD_DROPIN).ok().flatten().is_some() {
            let t = Takeover { ifname: String::new(), manager: axross_wifi_core::host::Manager::Iwd, phy: None };
            if let Err(e) = self.sys.hand_back(&t) {
                self.note(format!("iwd's drop-in: {e}"));
            }
        }
    }

    /// The JSON status (no secrets).
    pub fn status_value(&mut self) -> serde_json::Value {
        let pending = self.pending();
        let plan = self.plan.as_ref();
        serde_json::json!({
            "profile": plan.map(|p| p.profile.clone()),
            "confirmed": self.confirmed.as_ref().map(|p| p.profile.clone()),
            "units": self.units.values().collect::<Vec<_>>(),
            "interfaces": plan.map(|p| p.interfaces.iter().map(|i| serde_json::json!({
                "name": i.name, "phy": i.phy, "type": i.iftype.label(), "network": i.network, "ssid": i.ssid
            })).collect::<Vec<_>>()).unwrap_or_default(),
            "networks": plan.map(|p| p.networks.clone()).unwrap_or_default(),
            "zones": plan.map(|p| p.zones.clone()).unwrap_or_default(),
            "bridges": plan.map(|p| p.bridges.clone()).unwrap_or_default(),
            "pending_confirmation": pending.map(|(id, s)| serde_json::json!({
                "id": id,
                "seconds_left": s,
                "session_risk": self.pending.as_ref().map(|p| p.risk.clone()).unwrap_or_default(),
            })),
            "refused_uplinks": self.refused_uplinks,
            "taken_over": self.journal.taken,
            "routes_waiting": self.routes.iter().filter(|r| !r.installed).map(|r| r.op.dev.clone()).collect::<Vec<_>>(),
            "firewall": self.applied_nft,
        })
    }
}

/// The log lines of programs and the helper, redacted.
pub fn tail(log: &Arc<Mutex<Log>>, since: u64) -> (u64, Vec<String>) {
    log.lock().map(|l| l.since(since)).unwrap_or((since, Vec::new()))
}

/// `net/ipv4/conf/IF/forwarding` of an interface that is not ours.
fn is_system_v4_forwarding(key: &str) -> bool {
    key.starts_with("net/ipv4/conf/")
        && key.ends_with("/forwarding")
        && sysctl_ifname(key).is_some_and(|i| !is_own_ifname(i))
}

/// The interface of a per-interface sysctl (`net/ipv4/conf/IF/...`).
fn sysctl_ifname(key: &str) -> Option<&str> {
    let mut p = key.split('/');
    match (p.next(), p.next(), p.next(), p.next()) {
        (Some("net"), Some("ipv4" | "ipv6"), Some("conf"), Some(i)) => Some(i),
        _ => None,
    }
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

    fn plan_with(p: &Profile, host: &axross_wifi_core::host::HostState) -> Plan {
        axross_wifi_core::plan::plan(p, Some(&secrets()), &fixtures::caps3(), host, &[])
    }

    fn plan_for(p: &Profile) -> Plan {
        plan_with(p, &fixtures::host())
    }

    fn profile() -> Profile {
        Profile::from_toml(fixtures::PROFILE).unwrap()
    }

    fn executor() -> Executor<FakeSystem> {
        let mut fake = FakeSystem { caps: fixtures::caps3(), host: fixtures::host(), ..FakeSystem::default() };
        fake.links.insert("wlan1".into(), true);
        fake.links.insert("wlan2".into(), true);
        fake.leases.insert(
            "axw1s0".into(),
            axross_wifi_core::host::Lease {
                addr: "192.168.50.9".parse().unwrap(),
                len: 24,
                router: Some("192.168.50.1".parse().unwrap()),
            },
        );
        Executor::new(fake, Arc::new(Mutex::new(Log::new(false))))
    }

    /// Nothing of an apply is left: what the review's H1 repro showed
    /// running after a revert.
    fn assert_clean(f: &FakeSystem) {
        assert!(f.nft_table.is_none(), "table left");
        assert!(f.sysctls.values().all(|v| v == "0"), "sysctls: {:?}", f.sysctls);
        assert!(f.procs.values().all(|p| p.is_some()), "processes running: {:?}", f.procs);
        assert!(f.released.is_empty(), "cards not handed back: {:?}", f.released);
        assert_eq!(f.links.get("wlan1"), Some(&true), "wlan1 not unparked");
        // (axw0a1 is hostapd's: it goes with hostapd)
        assert!(
            !f.links.keys().any(|l| l.starts_with("axw") && l != "axw0a1"),
            "interfaces left: {:?}",
            f.links.keys()
        );
        assert!(f.routes.is_empty() && f.rules.is_empty());
        assert!(!f.files.contains_key(JOURNAL));
    }

    #[test]
    fn apply_in_order() {
        let mut ex = executor();
        ex.apply(plan_for(&profile()), 1000, true).unwrap().expect("a confirmation");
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
        assert!(f.has("new_interface axw0a0 phy1 managed"));
        assert!(!f.has("new_interface axw0a1"), "hostapd's second BSS");
        for (path, (content, mode)) in &f.files {
            if content.contains("lab sae password") {
                assert_eq!(*mode, 0o600, "{path}");
            }
        }
        // the station's router came from its lease (dhcpcd sets no default)
        assert!(f.routes.iter().any(|r| r.contains("dev axw1s0 via Some(192.168.50.1)")), "{:?}", f.routes);
        // eth0 was not a router: the guard keeps it from routing between
        // the host's other networks
        let t = f.nft_table.as_ref().unwrap().to_string();
        assert!(t.contains("forwarding was off here"), "{t}");
    }

    #[test]
    fn an_unconfirmed_first_apply_leaves_nothing() {
        let mut ex = executor();
        ex.apply(plan_for(&profile()), 1000, true).unwrap().unwrap();
        ex.sys.now += 31_000;
        ex.tick();
        assert_clean(&ex.sys);
        assert!(ex.profile().is_none());
    }

    #[test]
    fn revert_goes_to_the_last_confirmed_state_not_an_unconfirmed_one() {
        let mut ex = executor();
        // A: only the lab network, confirmed
        let mut a = profile();
        a.networks.retain(|n| n.id == "lab");
        a.policies.retain(|x| x.from == "lab");
        ex.apply(plan_for(&a), 1000, false).unwrap();
        let a_nft = ex.sys.nft_table.clone();
        // B and C, both unconfirmed, inside one window
        ex.apply(plan_for(&profile()), 1000, true).unwrap().unwrap();
        let mut c = profile();
        c.policies.clear();
        let id = ex.apply(plan_for(&c), 1000, true).unwrap().unwrap();
        assert!(ex.sys.procs.values().filter(|p| p.is_none()).count() > 2);
        ex.sys.now += 31_000;
        ex.tick();
        assert_eq!(ex.profile(), Some("lab"));
        assert_eq!(ex.sys.nft_table, a_nft, "A's firewall, not B's");
        assert!(ex.sys.released.contains("wlan1"), "A uses r1");
        assert!(!ex.sys.released.contains("wlan2"), "C's station card is handed back");
        assert!(!ex.sys.links.contains_key("axw1s0"));
        assert!(
            ex.units().iter().all(|u| u.id == "hostapd-r1" || u.id.starts_with("dnsmasq-axw0a")),
            "{:?}",
            ex.units()
        );
        assert!(ex.confirm(&id, 1000).is_err(), "too late");
        ex.stop_all();
        assert_clean(&ex.sys);
    }

    #[test]
    fn the_session_card_comes_back_without_confirmation() {
        let mut h = fixtures::host();
        h.session_ifaces = vec!["wlan1".into()];
        let mut p = profile();
        p.radios[0].force_session_takeover = true;
        let pl = plan_with(&p, &h);
        assert!(!pl.has_errors(), "{:#?}", pl.diags);
        let mut ex = executor();
        assert!(ex.apply(pl.clone(), 1000, false).unwrap_err().contains("confirmation"), "never without the timer");
        assert!(ex.sys.ops.is_empty());
        ex.apply(pl, 1000, true).unwrap().unwrap();
        assert_eq!(ex.sys.links.get("wlan1"), Some(&false), "taken");
        ex.sys.now += 31_000;
        ex.tick();
        assert_clean(&ex.sys);
        assert!(ex.sys.has("hand_back wlan1 NetworkManager"));
    }

    #[test]
    fn revert_now_and_confirm_rules() {
        let mut ex = executor();
        let id = ex.apply(plan_for(&profile()), 1000, true).unwrap().unwrap();
        assert!(ex.revert_now(&id, 1001).is_err());
        ex.revert_now(&id, 1000).unwrap();
        assert_clean(&ex.sys);
        let id = ex.apply(plan_for(&profile()), 1000, true).unwrap().unwrap();
        ex.confirm(&id, 0).unwrap();
        ex.sys.now += 60_000;
        ex.tick();
        assert!(ex.sys.nft_table.is_some(), "confirmed: kept");
        // the same plan again: nothing to confirm
        assert!(ex.apply(plan_for(&profile()), 1000, true).unwrap().is_none());
    }

    #[test]
    fn a_failure_goes_back_to_the_confirmed_state() {
        let mut ex = executor();
        ex.sys.fail_on = Some("spawn hostapd-r1".into());
        assert!(ex.apply(plan_for(&profile()), 1000, true).unwrap_err().contains("injected"));
        assert_clean(&ex.sys);
        // with a confirmed state: back to it
        let mut ex = executor();
        let mut a = profile();
        a.networks.retain(|n| n.id == "uplink");
        a.policies.clear();
        ex.apply(plan_for(&a), 1000, false).unwrap();
        ex.sys.fail_on = Some("spawn hostapd-r1".into());
        assert!(ex.apply(plan_for(&profile()), 1000, true).is_err());
        assert_eq!(ex.profile(), Some("lab"));
        assert!(ex.sys.links.contains_key("axw1s0") && !ex.sys.links.contains_key("axw0a0"));
        assert!(!ex.sys.released.contains("wlan1"));
    }

    /// Fable review (M1): an apply that remade an interface (another
    /// address, radio or mode) and then failed left that interface as the
    /// failed plan made it, with the confirmed plan's programs on it.
    #[test]
    fn a_failed_apply_puts_a_remade_interface_back() {
        let mut ex = executor();
        let a = plan_for(&profile());
        ex.apply(a.clone(), 1000, false).unwrap();
        let mut b = a.clone();
        b.profile = "lab-b".into();
        let i = b.interfaces.iter_mut().find(|i| i.name == "axw1s0").expect("the station");
        assert!(i.mac.is_none());
        i.mac = Some("02:00:00:00:09:09".into());
        ex.sys.fail_on = Some("spawn wpa-uplink".into());
        assert!(ex.apply(b, 1000, true).is_err());
        assert_eq!(ex.profile(), Some("lab"));
        let ops = &ex.sys.ops;
        let set = ops.iter().rposition(|o| o.starts_with("set_mac axw1s0")).expect("the failed plan's address");
        let made = ops.iter().rposition(|o| o.starts_with("new_interface axw1s0")).unwrap();
        assert!(made > set, "axw1s0 keeps the failed plan's address: {:#?}", &ops[set..]);
        assert!(ops[set..made].iter().any(|o| o.starts_with("del_interface axw1s0")));
        // and the confirmed plan's programs run on it again
        assert!(ops[made..].iter().any(|o| o.starts_with("spawn wpa-uplink")), "{:#?}", &ops[made..]);
        // the timer's revert and a second failure find the same state
        ex.sys.fail_on = Some("spawn wpa-uplink".into());
        let mut c = a.clone();
        c.profile = "lab-c".into();
        c.interfaces.iter_mut().find(|i| i.name == "axw1s0").unwrap().four_addr = true;
        assert!(ex.apply(c, 1000, true).is_err());
        let ops = &ex.sys.ops;
        let made = ops.iter().rposition(|o| o.starts_with("new_interface axw1s0")).unwrap();
        assert!(!ops[made].contains("4addr"), "{}", ops[made]);
    }

    /// Fable review (M1): an interface made anew under its old name gets
    /// its addresses and routes again (they went with the old one).
    #[test]
    fn a_remade_interface_gets_its_addresses_and_routes_again() {
        let mut ex = executor();
        let a = plan_for(&profile());
        ex.apply(a.clone(), 1000, false).unwrap();
        assert!(ex.sys.addrs.get("axw0a0").is_some_and(|v| !v.is_empty()));
        assert!(ex.sys.routes.iter().any(|r| r.contains(" dev axw1s0 ")), "{:?}", ex.sys.routes);
        let mut b = a.clone();
        for n in ["axw0a0", "axw1s0"] {
            b.interfaces.iter_mut().find(|i| i.name == n).unwrap().mac = Some("02:00:00:00:09:09".into());
        }
        ex.apply(b, 1000, false).unwrap();
        assert!(ex.sys.has("set_mac axw0a0") && ex.sys.has("set_mac axw1s0"));
        assert!(ex.sys.addrs.get("axw0a0").is_some_and(|v| !v.is_empty()), "the router address is gone");
        assert!(ex.sys.routes.iter().any(|r| r.contains(" dev axw1s0 ")), "the uplink's route is gone");
    }

    /// Fable review (M4): forwarding that another program switched on for
    /// the whole host after our apply is not switched off again on an
    /// interface we had switched on ourselves.
    #[test]
    fn forwarding_switched_on_by_others_since_is_left_on() {
        // the control: nobody touched the global switch
        let mut ex = executor();
        ex.sys.ip_forward = Some("0".into());
        ex.apply(plan_for(&profile()), 1000, false).unwrap();
        assert_eq!(ex.sys.sysctls["net/ipv4/conf/eth0/forwarding"], "1");
        ex.stop_all();
        assert_eq!(ex.sys.sysctls["net/ipv4/conf/eth0/forwarding"], "0");
        // Docker (say) starts after the apply: net.ipv4.ip_forward = 1
        let mut ex = executor();
        ex.sys.ip_forward = Some("0".into());
        ex.apply(plan_for(&profile()), 1000, false).unwrap();
        assert!(ex.sys.files[JOURNAL].0.contains("\"ip_forward\": \"0\""), "{}", ex.sys.files[JOURNAL].0);
        ex.sys.ip_forward = Some("1".into());
        let before = ex.sys.ops.len();
        ex.stop_all();
        assert_eq!(ex.sys.sysctls["net/ipv4/conf/eth0/forwarding"], "1", "their forwarding was cut");
        assert!(!ex.sys.ops[before..].iter().any(|o| o == "sysctl net/ipv4/conf/eth0/forwarding=0"));
        // it was on before us already: an interface someone had switched
        // off on purpose goes back to off
        let mut ex = executor();
        ex.sys.ip_forward = Some("1".into());
        ex.apply(plan_for(&profile()), 1000, false).unwrap();
        ex.stop_all();
        assert_eq!(ex.sys.sysctls["net/ipv4/conf/eth0/forwarding"], "0");
    }

    #[test]
    fn reconcile_touches_only_what_changed() {
        let mut ex = executor();
        let mut p = profile();
        ex.apply(plan_for(&p), 1000, false).unwrap();
        let before = ex.sys.ops.len();
        p.networks.retain(|n| n.id != "uplink");
        p.policies.retain(|x| x.to != "wan2");
        ex.apply(plan_for(&p), 1000, false).unwrap();
        let new_ops = &ex.sys.ops[before..];
        assert!(new_ops.iter().any(|o| o.starts_with("del_interface axw1s0")), "{new_ops:#?}");
        assert!(!new_ops.iter().any(|o| o.starts_with("spawn hostapd-r1")), "hostapd untouched: {new_ops:#?}");
        assert!(!new_ops.iter().any(|o| o.starts_with("new_interface axw0a0")));
        ex.stop_all();
        assert_clean(&ex.sys);
    }

    #[test]
    fn supervision_restarts_then_gives_up() {
        let mut ex = executor();
        ex.apply(plan_for(&profile()), 1000, false).unwrap();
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
    fn crash_cleanup_touches_only_ours() {
        let mut ex = executor();
        ex.apply(plan_for(&profile()), 1000, false).unwrap();
        let mut journal: Journal = serde_json::from_str(&ex.sys.files[JOURNAL].0).unwrap();
        // a damaged journal naming foreign things
        journal.ifaces.push("wlan5".into());
        journal.parked.push(("all".into(), true));
        journal.runtime_files.push("/etc/passwd".into());
        let mut fresh = executor();
        fresh.sys.links.insert("wlan5".into(), true);
        fresh.sys.links.insert("axwscan1".into(), true);
        fresh.sys.files.insert(JOURNAL.into(), (serde_json::to_string(&journal).unwrap(), 0o600));
        fresh.cleanup_from_journal();
        let f = &fresh.sys;
        assert!(f.has("del_interface axw0a0") && f.has("del_interface axw1s0"));
        assert!(f.has("del_interface axwscan1"), "a scan interface of a crashed run");
        assert!(!f.has("del_interface wlan5"), "never a foreign interface");
        assert!(!f.has("set_link all"));
        assert!(!f.has("remove /etc/passwd"));
        assert!(f.has("hand_back wlan1 NetworkManager"));
        assert!(f.has("flush_ours"));
        assert!(f.has("nft apply 2"), "the table removed: {:#?}", f.ops);
        assert!(!f.files.contains_key(JOURNAL));
        // the crashed run's unit folders (CI hwsim sigkill_cleanup)
        assert!(!journal.children.is_empty());
        for (unit, ..) in &journal.children {
            assert!(f.has(&format!("rmdir {RUN_DIR}/{unit}")), "{unit}'s folder: {:#?}", f.ops);
        }
    }

    #[test]
    fn refused_plans_and_names() {
        let mut ex = executor();
        let bad = axross_wifi_core::plan::plan(
            &profile(),
            Some(&fixtures::secrets()),
            &fixtures::caps3(),
            &fixtures::host(),
            &[],
        );
        assert!(ex.apply(bad, 1000, false).unwrap_err().contains("errors"));
        assert!(ex.sys.ops.is_empty(), "nothing touched");
        let mut p = plan_for(&profile());
        p.interfaces[0].name = "wlan9".into();
        assert!(ex.apply(p, 1000, false).is_err());
        assert!(!ex.sys.has("new_interface wlan9"));
        let mut ex = executor();
        let mut p = plan_for(&profile());
        p.units[0].files[0].name = "../escape".into();
        assert!(ex.apply(p, 1000, false).unwrap_err().contains("bad file name"));
        assert!(!ex.sys.files.keys().any(|k| k.contains("escape")));
    }

    #[test]
    fn ipv6_forwarding_keeps_router_advertisements() {
        let mut ex = executor();
        ex.sys.accept_ra = vec![("eth0".into(), "1".into()), ("wlan0".into(), "0".into())];
        let mut p = profile();
        p.policies.push(axross_wifi_core::profile::Policy {
            from: "guest".into(),
            to: "lab".into(),
            action: axross_wifi_core::profile::Action::Allow,
        });
        let pl = plan_for(&p);
        assert!(pl.ipv6_forwarding);
        ex.apply(pl, 1000, false).unwrap();
        let ra = ex.sys.index("sysctl net/ipv6/conf/eth0/accept_ra=2").expect("accept_ra 2 on eth0");
        let fw = ex.sys.index("sysctl net/ipv6/conf/all/forwarding=1").expect("all.forwarding");
        assert!(ra < fw, "router advertisements kept before forwarding goes on");
        assert!(!ex.sys.has("sysctl net/ipv6/conf/wlan0/accept_ra"), "wlan0 took none");
        assert!(ex.sys.nft_table.as_ref().unwrap().to_string().contains("IPv6 forwarding was off"));
        ex.stop_all();
        let back_fw = ex.sys.ops.iter().rposition(|o| o == "sysctl net/ipv6/conf/all/forwarding=0").unwrap();
        let back_ra = ex
            .sys
            .ops
            .iter()
            .rposition(|o| o == "sysctl net/ipv6/conf/eth0/accept_ra=1")
            .expect("back to its old value");
        assert!(back_fw < back_ra, "forwarding off first");
    }

    #[test]
    fn bridges_are_made_and_removed() {
        let text = format!(
            "{}\n[[network]]\nid = \"port-ap\"\nrole = \"ap\"\nradio = \"r1\"\nssid = \"Port\"\nzone = \"wan\"\nbridge = \"eth1\"\n",
            fixtures::PROFILE
        );
        let p = Profile::from_toml(&text).unwrap();
        let mut ex = executor();
        ex.apply(plan_for(&p), 1000, false).unwrap();
        assert!(ex.sys.has("new_bridge axwbr0"));
        assert_eq!(ex.sys.bridges["axwbr0"], vec!["eth1"]);
        ex.stop_all();
        assert!(ex.sys.has("set_master eth1 -") && ex.sys.has("del_bridge axwbr0"));
        assert_clean(&ex.sys);
    }
}
