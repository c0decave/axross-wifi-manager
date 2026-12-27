//! The window: a top bar (profile, helper state, Apply, Stop), tabs
//! (Canvas, Networks, Firewall, Radios, Log), the findings at the bottom,
//! and the keep-or-revert dialog (docs/DESIGN.md § 6.2). Every slow call
//! goes through the worker thread.

use std::time::{Duration, Instant};

use axross_wifi_core::caps::SystemCaps;
use axross_wifi_core::host::HostState;
use axross_wifi_core::i18n::Lang;
use axross_wifi_core::plan::{self, Level, Plan};
use axross_wifi_core::profile::{
    Action, Band, ChannelSel, ClientMode, DhcpServer, HostAccess, Ipv6Mode, Policy, Profile, Role, SecMode, Secrets,
    SubnetSel, ZoneKind, valid_profile_name,
};
use axross_wifi_core::{firewall, secrets_check, t};
use egui::{RichText, Stroke};

use crate::canvas::{self, CanvasState, NewNode};
use crate::theme;
use crate::worker::{Req, Res, Worker};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Canvas,
    Networks,
    Firewall,
    Radios,
    Log,
}

/// What the window waits for (shown in the top bar, in the language in use).
#[derive(Clone, PartialEq, Eq)]
enum Busy {
    Stopping,
    Applying(String),
    Confirming,
    Reverting,
    Surveying(String),
}

impl Busy {
    fn text(&self) -> String {
        match self {
            Busy::Stopping => t!("gui.busy.stopping"),
            Busy::Applying(n) => t!("gui.busy.applying", name = n.as_str()),
            Busy::Confirming => t!("gui.busy.confirming"),
            Busy::Reverting => t!("gui.busy.reverting"),
            Busy::Surveying(p) => t!("gui.busy.surveying", phy = p.as_str()),
        }
    }
}

pub struct App {
    w: Worker,
    pub tab: Tab,
    dark: bool,
    caps: Option<Result<(SystemCaps, HostState), String>>,
    profiles: Vec<String>,
    pub profile: Option<Profile>,
    dirty: bool,
    secrets: Secrets,
    plan: Option<Plan>,
    canvas: CanvasState,
    selected_net: Option<String>,
    secret_input: String,
    /// The secret name `secret_input` was typed for (another network's
    /// field starts empty).
    secret_for: String,
    new_name: String,
    delete_armed: bool,
    helper: Option<Result<serde_json::Value, String>>,
    last_poll: Option<Instant>,
    /// A status request is out (never more than one).
    status_out: bool,
    logs_out: bool,
    busy: Option<Busy>,
    message: Option<(bool, String)>,
    confirm: Option<(String, Instant, u32)>,
    /// The pending change takes the uplink or a remote session's card.
    confirm_risk: Vec<String>,
    log: Vec<String>,
    log_next: u64,
    scan: Option<serde_json::Value>,
    show_networks: bool,
    demo: bool,
    /// The language chosen here: `auto` (the system's) or a code (`de`, `en`, `pl`, `es`).
    language: String,
}

impl App {
    pub fn new(ctx: &egui::Context, w: Worker, demo: bool) -> App {
        theme::apply(ctx, true);
        for r in [Req::Caps, Req::ListProfiles, Req::Secrets, Req::HelperStatus] {
            let _ = w.tx.send(r);
        }
        App {
            w,
            tab: Tab::Canvas,
            dark: true,
            caps: None,
            profiles: Vec::new(),
            profile: None,
            dirty: false,
            secrets: Secrets::default(),
            plan: None,
            canvas: CanvasState::default(),
            selected_net: None,
            secret_input: String::new(),
            secret_for: String::new(),
            new_name: String::new(),
            delete_armed: false,
            helper: None,
            last_poll: None,
            confirm_risk: Vec::new(),
            status_out: false,
            logs_out: false,
            busy: None,
            message: None,
            confirm: None,
            log: Vec::new(),
            log_next: 0,
            scan: None,
            show_networks: false,
            demo,
            language: "auto".into(),
        }
    }

    /// The language setting read at start (`None`: the system's).
    pub fn set_language_setting(&mut self, saved: Option<String>) {
        self.language = saved.unwrap_or_else(|| "auto".into());
    }

    /// The language chosen in the window: at once, and remembered.
    fn choose_language(&mut self, setting: &str) {
        self.language = setting.to_string();
        crate::apply_language(setting);
        self.send(Req::SetLanguage(setting.to_string()));
        // (the findings are made again in the new language; a notice made in the old one goes)
        self.message = None;
        self.canvas.message = None;
        self.replan();
    }

    /// Whether the radios have been read (the tests wait for it).
    #[cfg(test)]
    pub fn has_caps(&self) -> bool {
        self.caps.is_some()
    }

    /// A pending change as the helper reports it, with a session at risk (its dialog is the widest text).
    #[cfg(test)]
    pub fn show_pending_change_for_test(&mut self) {
        self.confirm = Some(("id".into(), Instant::now(), 30));
        self.confirm_risk = vec!["wlan0".into(), "wlan1".into()];
        self.message = Some((false, t!("gui.confirm.timeout")));
    }

    /// A profile with errors in it.
    #[cfg(test)]
    pub fn break_profile_for_test(&mut self) {
        if let Some(p) = self.profile.as_mut() {
            p.networks[0].zone = "nowhere".into();
        }
        self.confirm = None;
        self.changed();
    }

    #[cfg(test)]
    pub fn refresh_for_test(&mut self) {
        self.replan();
    }

    /// After the language of the tests changed: the findings are made again.
    #[cfg(test)]
    pub fn refresh_texts(&mut self) {
        self.message = None;
        self.replan();
    }

    #[cfg(test)]
    pub fn first_error_for_test(&self) -> Option<String> {
        self.plan.as_ref()?.errors().next().map(|d| d.message.clone())
    }

    /// Select a network in the Networks tab (the screenshots).
    #[cfg(test)]
    pub fn select_network(&mut self, id: &str) {
        self.selected_net = Some(id.into());
    }

    /// A demo profile (no files touched until saved).
    pub fn load_demo(&mut self) {
        let (p, s) = crate::worker::demo_profile();
        self.secrets = s;
        self.profile = Some(p);
        self.replan();
    }

    fn send(&self, r: Req) {
        let _ = self.w.tx.send(r);
    }

    /// Validate live: the plan without secrets (no key derivation on the
    /// window's thread), plus the secret rules.
    fn replan(&mut self) {
        let (Some(p), Some(Ok((caps, host)))) = (&self.profile, &self.caps) else {
            self.plan = None;
            return;
        };
        let mut pl = plan::plan(p, None, caps, host, &[]);
        pl.diags.retain(|d| d.key != "plan.preview.no_secrets" && d.key != "plan.sec.needs_secret");
        for n in p.networks.iter().filter(|n| n.enabled) {
            for problem in secrets_check::check_network(n, &self.secrets) {
                pl.diags.push(plan::Diag {
                    level: Level::Error,
                    subject: format!("network:{}", n.id),
                    message: problem,
                    key: "sec.problem".into(),
                });
            }
        }
        self.plan = Some(pl);
    }

    fn poll(&mut self) {
        while let Ok(r) = self.w.rx.try_recv() {
            match r {
                Res::Caps(c) => {
                    self.caps = Some(c);
                    self.replan();
                }
                Res::Profiles(v) => {
                    self.profiles = v;
                    if self.profile.is_none()
                        && !self.demo
                        && let Some(first) = self.profiles.first()
                    {
                        self.send(Req::Load(first.clone()));
                    }
                }
                Res::Loaded(r) => match r {
                    Ok(p) => {
                        self.profile = Some(p);
                        self.dirty = false;
                        self.selected_net = None;
                        self.replan();
                    }
                    Err(e) => self.message = Some((false, localize(&e))),
                },
                Res::Saved(r) => match r {
                    Ok(p) => {
                        self.dirty = false;
                        if !self.profiles.contains(&p.name) {
                            self.profiles.push(p.name.clone());
                            self.profiles.sort();
                        }
                        self.profile = Some(p);
                        self.message = Some((true, t!("gui.msg.saved")));
                        self.replan();
                    }
                    Err(e) => self.message = Some((false, localize(&e))),
                },
                Res::Deleted(r) => match r {
                    Ok(n) => {
                        self.profiles.retain(|x| *x != n);
                        self.profile = None;
                        self.plan = None;
                    }
                    Err(e) => self.message = Some((false, localize(&e))),
                },
                Res::Secrets(r) => match r {
                    Ok(s) => {
                        self.secrets = s;
                        self.replan();
                    }
                    Err(e) => self.message = Some((false, localize(&e))),
                },
                Res::HelperStatus(r) => {
                    self.status_out = false;
                    // the countdown is the helper's own
                    if let Ok(v) = &r {
                        match v["pending_confirmation"].as_object() {
                            Some(pc) => {
                                if let (Some(id), Some(left)) = (pc["id"].as_str(), pc["seconds_left"].as_u64()) {
                                    self.confirm = Some((id.to_string(), Instant::now(), left as u32));
                                }
                                self.confirm_risk = pc["session_risk"]
                                    .as_array()
                                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                                    .unwrap_or_default();
                            }
                            None => {
                                if self.confirm.take().is_some() && self.busy.is_none() {
                                    self.message = Some((true, t!("gui.msg.no_longer_pending")));
                                }
                            }
                        }
                    }
                    // (busy: the last question is still out; keep what we had)
                    if !matches!(&r, Err(e) if e == axross_wifi_client::helper::BUSY) {
                        self.helper = Some(r);
                    }
                }
                Res::Scan(r) => {
                    self.busy = None;
                    match r {
                        Ok(v) => self.scan = Some(v),
                        Err(e) => self.message = Some((false, t!("gui.msg.scan_failed", detail = localize(&e)))),
                    }
                }
                Res::Logs(r) => {
                    self.logs_out = false;
                    if let Ok((next, lines)) = r {
                        self.log_next = next;
                        self.log.extend(lines);
                        let n = self.log.len();
                        if n > 2000 {
                            self.log.drain(..n - 2000);
                        }
                    }
                }
                Res::Job(what, r) => {
                    self.busy = None;
                    match r {
                        Ok(j) if j.state == "done" => {
                            if let Some(id) = j.confirm_id.clone() {
                                let secs = self
                                    .profile
                                    .as_ref()
                                    .map(|p| p.settings.confirm_seconds.clamp(10, 300))
                                    .unwrap_or(30);
                                self.confirm = Some((id, Instant::now(), secs));
                            }
                            if what == "confirm" || what == "revert" {
                                self.confirm = None;
                            }
                            self.message = Some((true, job_line(&what, &j.message)));
                        }
                        Ok(j) => self.message = Some((false, job_line(&what, &j.message))),
                        Err(e) => self.message = Some((false, job_line(&what, &localize(&e)))),
                    }
                    self.send(Req::HelperStatus);
                }
            }
        }
        // the helper's state and log, a few times a second while it runs
        let due = self.last_poll.is_none_or(|t| t.elapsed() > Duration::from_millis(1500));
        if due && !self.demo {
            self.last_poll = Some(Instant::now());
            if !self.status_out {
                self.status_out = true;
                self.send(Req::HelperStatus);
            }
            if self.tab == Tab::Log && !self.logs_out {
                self.logs_out = true;
                self.send(Req::Logs(self.log_next));
            }
        }
    }

    fn changed(&mut self) {
        self.dirty = true;
        self.replan();
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let p = *theme::of(ui);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("axross-wifi-manager").strong().color(p.ink));
            ui.separator();
            let current = self.profile.as_ref().map(|x| x.name.clone()).unwrap_or_else(|| t!("gui.top.no_profile"));
            egui::ComboBox::from_id_salt("profile").selected_text(&current).show_ui(ui, |ui| {
                for n in self.profiles.clone() {
                    if ui.selectable_label(n == current, &n).clicked() && n != current {
                        self.send(Req::Load(n));
                    }
                }
            });
            ui.add(
                egui::TextEdit::singleline(&mut self.new_name)
                    .hint_text(t!("gui.top.new_profile"))
                    .desired_width(110.0),
            );
            if ui.button(t!("gui.top.new")).clicked() {
                let n = self.new_name.trim().to_string();
                if valid_profile_name(&n) && !self.profiles.contains(&n) {
                    self.send(Req::Save(Box::new(Profile::new(&n))));
                    self.new_name.clear();
                } else {
                    self.message = Some((false, t!("gui.msg.bad_name")));
                }
            }
            if let Some(pr) = &self.profile {
                let label = if self.dirty { t!("gui.top.save_dirty") } else { t!("gui.top.save") };
                if ui.add_enabled(self.dirty, egui::Button::new(label)).clicked() {
                    self.send(Req::Save(Box::new(pr.clone())));
                }
                // two steps: Delete, then "Really delete NAME?"
                if !self.delete_armed {
                    if ui.add_enabled(!self.demo, egui::Button::new(t!("gui.top.delete"))).clicked() {
                        self.delete_armed = true;
                    }
                } else {
                    if ui
                        .button(RichText::new(t!("gui.top.delete_sure", name = pr.name.as_str())).color(p.bad))
                        .clicked()
                    {
                        self.send(Req::Delete(pr.name.clone()));
                        self.delete_armed = false;
                    }
                    if ui.button(t!("gui.top.keep_it")).clicked() {
                        self.delete_armed = false;
                    }
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let current_lang = if self.language == "auto" {
                    t!("gui.lang.system")
                } else {
                    Lang::ALL
                        .iter()
                        .find(|l| l.code() == self.language)
                        .map_or_else(|| self.language.clone(), |l| l.native_name().to_string())
                };
                let mut picked: Option<String> = None;
                egui::ComboBox::from_id_salt("language")
                    .selected_text(current_lang)
                    .width(120.0)
                    .show_ui(ui, |ui| {
                        if ui.selectable_label(self.language == "auto", t!("gui.lang.system")).clicked() {
                            picked = Some("auto".into());
                        }
                        for l in Lang::ALL {
                            if ui.selectable_label(self.language == l.code(), l.native_name()).clicked() {
                                picked = Some(l.code().to_string());
                            }
                        }
                    })
                    .response
                    .on_hover_text(t!("gui.lang.tooltip"));
                if let Some(l) = picked {
                    self.choose_language(&l);
                }
                let mode = if self.dark { t!("gui.top.theme_paper") } else { t!("gui.top.theme_graphite") };
                if ui.button(mode).clicked() {
                    self.dark = !self.dark;
                    theme::apply(ui.ctx(), self.dark);
                }
                let running = self
                    .helper
                    .as_ref()
                    .and_then(|h| h.as_ref().ok())
                    .and_then(|v| v["profile"].as_str().map(str::to_string));
                let errors = self.plan.as_ref().is_some_and(Plan::has_errors);
                let can = self.profile.is_some() && self.busy.is_none() && !errors && !self.demo;
                if ui
                    .add_enabled(
                        self.busy.is_none() && running.is_some() && !self.demo,
                        egui::Button::new(t!("gui.top.stop")),
                    )
                    .clicked()
                {
                    self.busy = Some(Busy::Stopping);
                    self.send(Req::Stop);
                }
                let apply =
                    egui::Button::new(RichText::new(t!("gui.top.apply")).color(p.accent_ink).strong()).fill(p.accent);
                let r = ui.add_enabled(can, apply);
                let r = if errors {
                    r.on_disabled_hover_text(t!("gui.top.apply_errors"))
                } else if self.demo {
                    r.on_disabled_hover_text(t!("gui.top.demo_hover"))
                } else {
                    r
                };
                if r.clicked()
                    && let Some(pr) = &self.profile
                {
                    if self.dirty {
                        self.send(Req::Save(Box::new(pr.clone())));
                    }
                    self.busy = Some(Busy::Applying(pr.name.clone()));
                    self.send(Req::Apply(Box::new(pr.clone())));
                }
                if let Some(b) = &self.busy {
                    ui.spinner();
                    ui.label(RichText::new(b.text()).color(p.muted));
                }
                let state = match (&self.helper, self.demo) {
                    (_, true) => (t!("gui.state.demo"), p.muted),
                    (None, _) => (t!("gui.state.helper_wait"), p.muted),
                    (Some(Err(_)), _) => (t!("gui.state.helper_down"), p.muted),
                    (Some(Ok(_)), _) => match &running {
                        Some(n) => (t!("gui.state.running", name = n.as_str()), p.ok),
                        None => (t!("gui.state.nothing"), p.cool),
                    },
                };
                ui.label(RichText::new(state.0).color(state.1));
            });
        });
        ui.horizontal(|ui| {
            for (tab, name) in [
                (Tab::Canvas, t!("gui.tab.canvas")),
                (Tab::Networks, t!("gui.tab.networks")),
                (Tab::Firewall, t!("gui.tab.firewall")),
                (Tab::Radios, t!("gui.tab.radios")),
                (Tab::Log, t!("gui.tab.log")),
            ] {
                if ui.selectable_label(self.tab == tab, name).clicked() {
                    self.tab = tab;
                }
            }
        });
    }

    fn findings(&mut self, ui: &mut egui::Ui) {
        let p = *theme::of(ui);
        if let Some((ok, m)) = &self.message {
            ui.label(RichText::new(m).color(if *ok { p.ok } else { p.bad }));
        }
        if let Some(m) = &self.canvas.message {
            ui.label(RichText::new(m).color(p.muted));
        }
        let Some(pl) = &self.plan else {
            if let Some(Err(e)) = &self.caps {
                ui.label(RichText::new(t!("gui.findings.radios_error", detail = e.as_str())).color(p.bad));
            }
            return;
        };
        // iwd: ask before the helper may restart it without a card
        let iwd: Vec<String> = pl
            .errors()
            .filter(|d| d.key == "plan.radio.iwd_blocks")
            .filter_map(|d| d.subject.strip_prefix("radio:").map(str::to_string))
            .collect();
        let mut allow_iwd = false;
        if !iwd.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(t!("gui.iwd.banner", cards = iwd.join(", "))).color(p.accent));
                allow_iwd = ui.button(t!("gui.iwd.button")).on_hover_text(t!("gui.iwd.tooltip")).clicked();
            });
        }
        egui::ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
            if pl.diags.is_empty() {
                ui.label(RichText::new(t!("gui.findings.none")).color(p.ok));
            }
            for d in &pl.diags {
                let (c, tag) = match d.level {
                    Level::Error => (p.bad, t!("gui.level.error")),
                    Level::Warning => (p.accent, t!("gui.level.warning")),
                    Level::Info => (p.muted, t!("gui.level.note")),
                };
                let r = ui.label(
                    RichText::new(t!(
                        "gui.findings.line",
                        tag = tag.as_str(),
                        subject = d.subject.as_str(),
                        message = d.message.as_str()
                    ))
                    .color(c),
                );
                if r.clicked() {
                    self.canvas.selected = Some(d.subject.clone());
                }
            }
        });
        if allow_iwd && let Some(prof) = self.profile.as_mut() {
            for r in prof.radios.iter_mut().filter(|r| iwd.contains(&r.id)) {
                r.release_from_iwd = true;
            }
            self.changed();
        }
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some((id, since, secs)) = self.confirm.clone() else { return };
        let left = (secs as i64) - since.elapsed().as_secs() as i64;
        if left <= 0 {
            self.confirm = None;
            self.message = Some((false, t!("gui.confirm.timeout")));
            return;
        }
        egui::Window::new(t!("gui.confirm.title"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                let p = theme::of(ui);
                ui.label(t!("gui.confirm.body"));
                if !self.confirm_risk.is_empty() {
                    ui.label(RichText::new(t!("gui.confirm.risk", cards = self.confirm_risk.join(", "))).color(p.bad));
                }
                ui.label(RichText::new(t!("gui.confirm.countdown", secs = left)).font(theme::mono()).color(p.cool));
                ui.horizontal(|ui| {
                    let keep = egui::Button::new(RichText::new(t!("gui.confirm.keep")).color(p.accent_ink).strong())
                        .fill(p.accent);
                    if ui.add(keep).clicked() {
                        self.busy = Some(Busy::Confirming);
                        self.send(Req::Confirm(id.clone()));
                    }
                    if ui.button(t!("gui.confirm.revert")).clicked() {
                        self.busy = Some(Busy::Reverting);
                        self.send(Req::Revert(id.clone()));
                    }
                });
            });
        ctx.request_repaint_after(Duration::from_millis(500));
    }

    fn networks_tab(&mut self, ui: &mut egui::Ui) {
        let Some(prof) = self.profile.as_mut() else {
            ui.label(t!("gui.no_profile_yet"));
            return;
        };
        let pal = *theme::of(ui);
        let mut changed = false;
        let mut set_secret: Option<(String, String)> = None;
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            ui.label(RichText::new(t!("gui.networks.title")).text_style(theme::section()));
            for n in &prof.networks {
                let sel = self.selected_net.as_deref() == Some(n.id.as_str());
                if ui
                    .selectable_label(
                        sel,
                        format!("{}  ·  {}  ·  {}", n.id, crate::canvas::shown(&n.ssid), n.security.mode.label()),
                    )
                    .clicked()
                {
                    self.selected_net = Some(n.id.clone());
                }
            }
            ui.horizontal_wrapped(|ui| {
                for (role, label) in [
                    (Role::Ap, t!("gui.add.ap")),
                    (Role::Station, t!("gui.add.station")),
                    (Role::Mesh, t!("gui.add.mesh")),
                    (Role::Ibss, t!("gui.add.ibss")),
                ] {
                    if ui.button(label).clicked() {
                        let k = canvas::add(
                            prof,
                            NewNode::Network(role),
                            None,
                            egui::pos2(320.0, 40.0 + 90.0 * prof.networks.len() as f32),
                        );
                        self.selected_net = k.split_once(':').map(|(_, id)| id.to_string());
                        changed = true;
                    }
                }
            });
            let ui = &mut cols[1];
            let Some(id) = self.selected_net.clone() else {
                ui.label(RichText::new(t!("gui.networks.pick")).color(pal.muted));
                return;
            };
            let radios: Vec<String> = prof.radios.iter().map(|r| r.id.clone()).collect();
            let zones: Vec<String> = prof.zones.iter().map(|z| z.id.clone()).collect();
            let Some(n) = prof.networks.iter_mut().find(|n| n.id == id) else { return };
            ui.label(RichText::new(t!("gui.networks.network", id = id.as_str())).text_style(theme::section()));
            egui::Grid::new("net-edit").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label(t!("gui.net.enabled"));
                changed |= ui.checkbox(&mut n.enabled, "").changed();
                ui.end_row();
                ui.label(t!("gui.net.role"));
                egui::ComboBox::from_id_salt("role").selected_text(n.role.label()).show_ui(ui, |ui| {
                    for r in [Role::Ap, Role::Station, Role::Mesh, Role::Ibss] {
                        changed |= ui.selectable_value(&mut n.role, r, r.label()).changed();
                    }
                });
                ui.end_row();
                ui.label(t!("gui.net.radio"));
                combo_str(ui, "radio", &mut n.radio, &radios, &mut changed);
                ui.end_row();
                ui.label(if n.role == Role::Mesh { t!("gui.net.mesh_id") } else { t!("gui.net.ssid") });
                changed |= ui.text_edit_singleline(&mut n.ssid).changed();
                ui.end_row();
                ui.label(t!("gui.net.hidden"));
                changed |= ui.checkbox(&mut n.hidden, "").changed();
                ui.end_row();
                ui.label(t!("gui.net.security"));
                egui::ComboBox::from_id_salt("sec").selected_text(n.security.mode.label()).show_ui(ui, |ui| {
                    for m in [
                        SecMode::Open,
                        SecMode::Owe,
                        SecMode::OweTransition,
                        SecMode::Wpa2,
                        SecMode::Wpa3,
                        SecMode::Wpa2Wpa3,
                        SecMode::Wpa2Enterprise,
                        SecMode::Wpa3Enterprise,
                        SecMode::Wep,
                    ] {
                        changed |= ui.selectable_value(&mut n.security.mode, m, m.label()).changed();
                    }
                });
                ui.end_row();
                if n.security.mode == SecMode::Wep {
                    ui.label("");
                    changed |= ui
                        .checkbox(
                            &mut n.security.accept_broken_wep,
                            RichText::new(t!("gui.net.wep_ack")).color(pal.bad),
                        )
                        .changed();
                    ui.end_row();
                }
                if n.security.mode.needs_passphrase() {
                    ui.label(t!("gui.net.secret_name"));
                    let mut s = n.security.secret.clone().unwrap_or_default();
                    if ui.text_edit_singleline(&mut s).changed() {
                        n.security.secret = if s.is_empty() { None } else { Some(s) };
                        changed = true;
                    }
                    ui.end_row();
                    if let Some(name) = n.security.secret.clone() {
                        if self.secret_for != name {
                            self.secret_input.clear();
                            self.secret_for = name.clone();
                        }
                        let set = self.secrets.get(&name).is_some();
                        ui.label(if set { t!("gui.net.passphrase_set") } else { t!("gui.net.passphrase_unset") });
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.secret_input).password(true).desired_width(160.0),
                            );
                            if ui.button(t!("gui.net.store")).clicked() && !self.secret_input.is_empty() {
                                set_secret = Some((name.clone(), std::mem::take(&mut self.secret_input)));
                            }
                        });
                        ui.end_row();
                    }
                }
                ui.label(t!("gui.net.zone"));
                combo_str(ui, "zone", &mut n.zone, &zones, &mut changed);
                ui.end_row();
                if n.role == Role::Ap {
                    ui.label(t!("gui.net.isolation"));
                    changed |= ui.checkbox(&mut n.isolate_clients, "").changed();
                    ui.end_row();
                }
                if matches!(n.role, Role::Ap | Role::Station) {
                    ui.label(t!("gui.net.bridge"));
                    let mut b = n.bridge.clone().unwrap_or_default();
                    if ui
                        .add(egui::TextEdit::singleline(&mut b).hint_text(t!("gui.net.bridge_hint")))
                        .on_hover_text(t!("gui.net.bridge_tooltip"))
                        .changed()
                    {
                        let b = b.trim();
                        n.bridge = if b.is_empty() { None } else { Some(b.to_string()) };
                        changed = true;
                    }
                    ui.end_row();
                }
                if n.role == Role::Station {
                    ui.label(t!("gui.net.address"));
                    egui::ComboBox::from_id_salt("client").selected_text(format!("{:?}", n.client)).show_ui(ui, |ui| {
                        for c in [ClientMode::Dhcpcd, ClientMode::Networkd, ClientMode::Static, ClientMode::None] {
                            changed |= ui.selectable_value(&mut n.client, c, format!("{c:?}")).changed();
                        }
                    });
                    ui.end_row();
                    ui.label(t!("gui.net.default_route"));
                    changed |= ui.checkbox(&mut n.default_route, "").changed();
                    ui.end_row();
                } else {
                    ui.label(t!("gui.net.ipv4"));
                    let mut text = match n.ipv4 {
                        SubnetSel::Auto => "auto".to_string(),
                        SubnetSel::None => "none".to_string(),
                        SubnetSel::Fixed(f) => f.to_string(),
                    };
                    if ui.text_edit_singleline(&mut text).changed() {
                        let v = match text.trim() {
                            "auto" => Some(SubnetSel::Auto),
                            "none" => Some(SubnetSel::None),
                            t => t.parse().ok().map(SubnetSel::Fixed),
                        };
                        if let Some(v) = v {
                            n.ipv4 = v;
                            changed = true;
                        }
                    }
                    ui.end_row();
                    ui.label(t!("gui.net.ipv6"));
                    egui::ComboBox::from_id_salt("v6").selected_text(format!("{:?}", n.ipv6)).show_ui(ui, |ui| {
                        for m in [Ipv6Mode::Off, Ipv6Mode::Slaac, Ipv6Mode::SlaacDhcp, Ipv6Mode::Dhcp] {
                            changed |= ui.selectable_value(&mut n.ipv6, m, format!("{m:?}")).changed();
                        }
                    });
                    ui.end_row();
                    ui.label(t!("gui.net.dhcp"));
                    egui::ComboBox::from_id_salt("dhcp").selected_text(format!("{:?}", n.dhcp)).show_ui(ui, |ui| {
                        for m in [DhcpServer::Dnsmasq, DhcpServer::Networkd, DhcpServer::None] {
                            changed |= ui.selectable_value(&mut n.dhcp, m, format!("{m:?}")).changed();
                        }
                    });
                    ui.end_row();
                }
            });
            if ui.button(RichText::new(t!("gui.net.remove")).color(pal.bad)).clicked() {
                let _ = canvas::remove(prof, &format!("network:{id}"));
                self.selected_net = None;
                changed = true;
            }
        });
        if let Some((n, v)) = set_secret {
            self.send(Req::SetSecret(n, v));
        }
        if changed {
            self.changed();
        }
    }

    fn firewall_tab(&mut self, ui: &mut egui::Ui) {
        let Some(prof) = self.profile.as_mut() else {
            ui.label(t!("gui.no_profile_yet"));
            return;
        };
        let pal = *theme::of(ui);
        let mut changed = false;
        ui.label(RichText::new(t!("gui.fw.title")).text_style(theme::section()));
        ui.label(RichText::new(t!("gui.fw.help")).color(pal.muted));
        let zones: Vec<(String, ZoneKind)> = prof.zones.iter().map(|z| (z.id.clone(), z.kind)).collect();
        egui::Grid::new("matrix").striped(false).spacing([10.0, 6.0]).show(ui, |ui| {
            ui.label("");
            for (z, _) in &zones {
                ui.label(RichText::new(z).strong());
            }
            ui.end_row();
            for (from, _) in &zones {
                ui.label(RichText::new(from).strong());
                for (to, kind) in &zones {
                    if from == to {
                        ui.label(RichText::new("—").color(pal.muted));
                        continue;
                    }
                    let cur = prof.policies.iter().find(|x| &x.from == from && &x.to == to).map(|x| x.action);
                    let text = cur.map(|a| a.label()).unwrap_or_else(|| "–".to_string());
                    egui::ComboBox::from_id_salt(format!("cell-{from}-{to}")).selected_text(text).width(150.0).show_ui(
                        ui,
                        |ui| {
                            let mut opts = vec![None, Some(Action::Allow), Some(Action::Deny)];
                            if *kind == ZoneKind::Uplink {
                                opts = vec![
                                    None,
                                    Some(Action::Internet),
                                    Some(Action::Nat),
                                    Some(Action::Allow),
                                    Some(Action::Deny),
                                ];
                            }
                            for o in opts {
                                if ui
                                    .selectable_label(
                                        cur == o,
                                        o.map(|a| a.label()).unwrap_or_else(|| t!("gui.fw.nothing")),
                                    )
                                    .clicked()
                                {
                                    prof.policies.retain(|x| !(&x.from == from && &x.to == to));
                                    if let Some(a) = o {
                                        prof.policies.push(Policy { from: from.clone(), to: to.clone(), action: a });
                                    }
                                    changed = true;
                                }
                            }
                        },
                    );
                }
                ui.end_row();
            }
        });
        ui.add_space(8.0);
        ui.label(RichText::new(t!("gui.fw.host_access")).text_style(theme::section()));
        for z in prof.zones.iter_mut().filter(|z| z.kind == ZoneKind::Internal) {
            ui.horizontal(|ui| {
                ui.label(&z.id);
                for (a, l) in [
                    (HostAccess::None, t!("gui.fw.access_none")),
                    (HostAccess::Ssh, t!("gui.fw.access_ssh")),
                    (HostAccess::All, t!("gui.fw.access_all")),
                ] {
                    changed |= ui.selectable_value(&mut z.host_access, a, l).changed();
                }
            });
        }
        changed |= ui.checkbox(&mut prof.settings.nat66, t!("gui.fw.nat66")).changed();
        if changed {
            self.changed();
        }
        if let Some(pl) = &self.plan {
            ui.add_space(8.0);
            ui.label(RichText::new(t!("gui.fw.ruleset")).text_style(theme::section()));
            egui::ScrollArea::both().max_height(300.0).show(ui, |ui| {
                ui.label(RichText::new(firewall::render(&pl.nft)).font(theme::mono()).color(pal.cool));
            });
        }
    }

    fn radios_tab(&mut self, ui: &mut egui::Ui) {
        let pal = *theme::of(ui);
        match &self.caps {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(t!("gui.radios.reading"));
                });
            }
            Some(Err(e)) => {
                ui.label(RichText::new(t!("gui.radios.failed")).color(pal.bad).strong());
                ui.label(RichText::new(e).font(theme::mono()));
                if ui.button(t!("gui.radios.retry")).clicked() {
                    self.caps = None;
                    self.send(Req::Caps);
                }
            }
            Some(Ok((caps, _))) => {
                let caps = caps.clone();
                ui.horizontal(|ui| {
                    if ui.button(t!("gui.radios.refresh")).clicked() {
                        self.caps = None;
                        self.send(Req::Caps);
                    }
                    ui.checkbox(&mut self.show_networks, t!("gui.radios.show_networks"));
                });
                if let Some(prof) = self.profile.as_mut() {
                    let mut changed = false;
                    ui.label(RichText::new(t!("gui.radios.in_profile")).text_style(theme::section()));
                    for r in prof.radios.iter_mut() {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&r.id).strong());
                            egui::ComboBox::from_id_salt(format!("band-{}", r.id))
                                .selected_text(r.band.label())
                                .show_ui(ui, |ui| {
                                    for b in [Band::G2, Band::G5, Band::G6] {
                                        changed |= ui.selectable_value(&mut r.band, b, b.label()).changed();
                                    }
                                });
                            let mut ch = match r.channel {
                                ChannelSel::Auto => "auto".to_string(),
                                ChannelSel::Fixed(n) => n.to_string(),
                            };
                            ui.label(t!("gui.radios.channel"));
                            if ui.add(egui::TextEdit::singleline(&mut ch).desired_width(64.0)).changed() {
                                if ch == "auto" {
                                    r.channel = ChannelSel::Auto;
                                    changed = true;
                                } else if let Ok(n) = ch.parse() {
                                    r.channel = ChannelSel::Fixed(n);
                                    changed = true;
                                }
                            }
                            egui::ComboBox::from_id_salt(format!("w-{}", r.id))
                                .selected_text(format!("{} MHz", r.width))
                                .show_ui(ui, |ui| {
                                    for w in [20, 40, 80, 160] {
                                        changed |= ui.selectable_value(&mut r.width, w, format!("{w} MHz")).changed();
                                    }
                                });
                            let mut cc = r.country.clone().unwrap_or_default();
                            ui.label(t!("gui.radios.country"));
                            if ui.add(egui::TextEdit::singleline(&mut cc).char_limit(2).desired_width(56.0)).changed() {
                                r.country = if cc.is_empty() { None } else { Some(cc.to_ascii_uppercase()) };
                                changed = true;
                            }
                            changed |= ui.checkbox(&mut r.dfs, "DFS").changed();
                            changed |= ui
                                .checkbox(&mut r.allow_uplink_takeover, t!("gui.radios.take_uplink"))
                                .on_hover_text(t!("gui.radios.take_uplink_tip"))
                                .changed();
                            changed |= ui
                                .checkbox(&mut r.force_session_takeover, t!("gui.radios.take_session"))
                                .on_hover_text(t!("gui.radios.take_session_tip"))
                                .changed();
                        });
                        if r.allow_uplink_takeover || r.force_session_takeover {
                            ui.label(
                                RichText::new(t!("gui.radios.take_warning", id = r.id.as_str())).color(pal.accent),
                            );
                        }
                    }
                    if changed {
                        self.changed();
                    }
                }
                ui.add_space(8.0);
                for phy in &caps.phys {
                    ui.horizontal(|ui| {
                        if let Some(prof) = self.profile.as_mut()
                            && !prof.radios.iter().any(|r| {
                                r.matcher.phy.as_deref() == Some(phy.name.as_str())
                                    || r.matcher.mac.map(|m| m.to_string()) == phy.mac
                            })
                            && ui.button(t!("gui.radios.use", phy = phy.name.as_str())).clicked()
                        {
                            let k = canvas::add(
                                prof,
                                NewNode::Radio,
                                Some(&phy.name),
                                egui::pos2(40.0, 40.0 + 90.0 * prof.radios.len() as f32),
                            );
                            // by the permanent address when there is one
                            if let (Some(mac), Some(r)) = (
                                phy.mac.as_ref().and_then(|m| m.parse().ok()),
                                prof.radios.iter_mut().find(|r| format!("radio:{}", r.id) == k),
                            ) {
                                r.matcher.phy = None;
                                r.matcher.mac = Some(mac);
                            }
                            self.dirty = true;
                        }
                        if !self.demo && ui.button(t!("gui.radios.survey", phy = phy.name.as_str())).clicked() {
                            self.busy = Some(Busy::Surveying(phy.name.clone()));
                            self.send(Req::Scan(phy.name.clone(), self.show_networks));
                        }
                    });
                }
                if let Some(s) = &self.scan {
                    survey_view(ui, s);
                }
                crate::caps_view::show(ui, &caps);
                if self.dirty {
                    self.replan();
                }
            }
        }
    }

    fn log_tab(&mut self, ui: &mut egui::Ui) {
        let pal = *theme::of(ui);
        if let Some(Ok(st)) = &self.helper {
            for u in st["units"].as_array().cloned().unwrap_or_default() {
                let running = u["running"].as_bool() == Some(true);
                let failed = u["failed"].as_bool() == Some(true);
                ui.label(
                    RichText::new(t!(
                        "gui.log.unit",
                        id = u["id"].as_str().unwrap_or(""),
                        state = if failed {
                            t!("gui.log.failed")
                        } else if running {
                            t!("gui.log.running")
                        } else {
                            t!("gui.log.restarting")
                        },
                        restarts = u["restarts"].to_string()
                    ))
                    .font(theme::mono())
                    .color(if failed {
                        pal.bad
                    } else if running {
                        pal.ok
                    } else {
                        pal.accent
                    }),
                );
            }
        } else {
            ui.label(RichText::new(t!("gui.log.helper_down")).color(pal.muted));
        }
        ui.separator();
        egui::ScrollArea::vertical().stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
            for l in &self.log {
                ui.label(RichText::new(l).font(theme::mono()));
            }
        });
    }
}

/// What the helper said about a job, after the name of the job in the language in use (the
/// helper's own words stay as they are: they come from the system's tools).
fn job_line(what: &str, detail: &str) -> String {
    let name = match what {
        "apply" => t!("gui.job.apply"),
        "stop" => t!("gui.job.stop"),
        "confirm" => t!("gui.job.confirm"),
        "revert" => t!("gui.job.revert"),
        "demo" => t!("gui.job.demo"),
        other => other.to_string(),
    };
    t!("gui.job.line", what = name, detail = detail)
}

/// An error of the client (the connection, the files) as the window says it.
fn localize(e: &str) -> String {
    axross_wifi_client::helper::localize(e)
}

fn combo_str(ui: &mut egui::Ui, id: &str, value: &mut String, options: &[String], changed: &mut bool) {
    egui::ComboBox::from_id_salt(id).selected_text(value.clone()).show_ui(ui, |ui| {
        for o in options {
            if ui.selectable_label(value == o, o).clicked() {
                *value = o.clone();
                *changed = true;
            }
        }
    });
}

fn survey_view(ui: &mut egui::Ui, v: &serde_json::Value) {
    let pal = *theme::of(ui);
    let Ok(s) = serde_json::from_value::<axross_wifi_core::plan::Survey>(v["survey"].clone()) else { return };
    egui::Frame::new().fill(pal.paper2).stroke(Stroke::new(1.0, pal.rule)).inner_margin(egui::Margin::same(12)).show(
        ui,
        |ui| {
            ui.label(RichText::new(t!("gui.survey.title", phy = s.phy.as_str())).text_style(theme::section()));
            let max = s.channels.iter().map(|c| c.networks).max().unwrap_or(1).max(1) as f32;
            for c in &s.channels {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{:>5} MHz", c.freq_mhz)).font(theme::mono()));
                    let w = 160.0 * c.networks as f32 / max;
                    let (r, _) = ui.allocate_exact_size(egui::vec2(160.0, 10.0), egui::Sense::hover());
                    ui.painter().rect_filled(r, 2.0, pal.paper3);
                    ui.painter().rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(w, 10.0)), 2.0, pal.cool);
                    ui.label(
                        RichText::new(t!(
                            "gui.survey.row",
                            count = c.networks as usize,
                            busy = c
                                .busy
                                .map(|b| format!(", {}", t!("gui.survey.busy", percent = format!("{:.0}", b * 100.0))))
                                .unwrap_or_default(),
                            strongest = c
                                .strongest_dbm
                                .map(|d| format!(", {}", t!("gui.survey.strongest", dbm = format!("{d:.0}"))))
                                .unwrap_or_default()
                        ))
                        .color(pal.cool),
                    );
                });
            }
            if let Some(r) = v["recommended"].as_array() {
                for x in r {
                    ui.label(
                        RichText::new(t!(
                            "gui.survey.recommended",
                            band = x[0].as_str().unwrap_or(""),
                            channel = x[1].to_string()
                        ))
                        .color(pal.accent),
                    );
                }
            }
            for n in &s.networks {
                ui.label(
                    RichText::new(t!("gui.survey.seen", ssid = format!("{:?}", n.ssid), mhz = n.freq_mhz))
                        .color(pal.muted),
                );
            }
        },
    );
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl App {
    /// One frame of the whole window.
    pub fn draw(&mut self, ui: &mut egui::Ui) {
        self.poll();
        let ctx = ui.ctx().clone();
        if !self.demo {
            // keep asking the helper while idle: a change applied from the
            // CLI shows its countdown here too
            ctx.request_repaint_after(Duration::from_secs(2));
        }
        egui::Panel::top("top").show(ui, |ui| self.top_bar(ui));
        egui::Panel::bottom("findings").resizable(true).show(ui, |ui| self.findings(ui));
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Canvas => {
                if let Some(prof) = self.profile.as_mut() {
                    let mut add: Option<NewNode> = None;
                    ui.horizontal_wrapped(|ui| {
                        for (w, l) in [
                            (NewNode::Network(Role::Ap), t!("gui.add.ap")),
                            (NewNode::Network(Role::Station), t!("gui.add.station")),
                            (NewNode::Network(Role::Mesh), t!("gui.add.mesh")),
                            (NewNode::Network(Role::Ibss), t!("gui.add.ibss")),
                            (NewNode::Zone, t!("gui.add.zone")),
                            (NewNode::Uplink, t!("gui.add.uplink")),
                        ] {
                            if ui.button(l).clicked() {
                                add = Some(w);
                            }
                        }
                        ui.label(RichText::new(t!("gui.canvas.hint")).small());
                    });
                    let mut changed = false;
                    if let Some(w) = add {
                        let at = egui::pos2(420.0 - self.canvas.pan.x, 300.0 - self.canvas.pan.y);
                        let k = canvas::add(prof, w, None, at);
                        self.canvas.selected = Some(k);
                        changed = true;
                    }
                    let caps = self.caps.as_ref().and_then(|c| c.as_ref().ok()).map(|(c, _)| c);
                    changed |= canvas::show(ui, &mut self.canvas, prof, self.plan.as_ref(), caps);
                    if changed {
                        self.changed();
                    }
                } else {
                    ui.add_space(40.0);
                    ui.label(RichText::new(t!("gui.canvas.no_profile")).text_style(theme::section()));
                }
            }
            Tab::Networks => self.networks_tab(ui),
            Tab::Firewall => self.firewall_tab(ui),
            Tab::Radios => self.radios_tab(ui),
            Tab::Log => self.log_tab(ui),
        });
        self.confirm_dialog(&ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{Source, start};

    /// The whole window in demo mode, every tab, a few frames each, run
    /// headless (no renderer): no panic, the demo profile has no errors,
    /// the canvas and the matrix show its policies.
    #[test]
    fn every_tab_in_demo_mode() {
        let _lang = crate::testlang::english();
        let ctx = egui::Context::default();
        let dir = std::env::temp_dir().join(format!("axw-gui-{}", std::process::id()));
        let w = start(ctx.clone(), Source::Demo, axross_wifi_client::store::Store::at(&dir));
        let mut app = App::new(&ctx, w, true);
        app.load_demo();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1280.0, 820.0));
        let frame = |app: &mut App| {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            ctx.run_ui(input, |ui| app.draw(ui)).drop_without_applying_deltas();
        };
        // the worker answers the radios request
        for _ in 0..100 {
            frame(&mut app);
            if app.caps.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        frame(&mut app);
        let plan = app.plan.as_ref().expect("a plan once the radios are known");
        let errors: Vec<_> = plan.errors().collect();
        assert!(errors.is_empty(), "{errors:#?}");
        for t in [Tab::Canvas, Tab::Networks, Tab::Firewall, Tab::Radios, Tab::Log] {
            app.tab = t;
            app.selected_net = Some("guest".into());
            for _ in 0..3 {
                frame(&mut app);
            }
        }
        // a broken edit shows up as a finding at once
        if let Some(p) = app.profile.as_mut() {
            p.networks[0].zone = "nowhere".into();
        }
        app.changed();
        assert!(app.plan.as_ref().unwrap().has_errors());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
