//! The canvas: radios → networks → zones → uplinks, with the policy edges
//! "what goes where" (docs/DESIGN.md § 6.2). Built by dragging wires from
//! ports: a network's left port to a radio, its right port to a zone, a
//! zone's right port to another zone or an uplink (a policy). Validated live
//! against the radios' capabilities: nodes with errors get a red outline.
//!
//! The model part (nodes, edges, hit tests, the profile changes a gesture
//! makes) is pure and tested; [`show`] draws it and turns pointer input
//! into those changes.

use axross_wifi_core::caps::SystemCaps;
use axross_wifi_core::plan::{Level, Plan};
use axross_wifi_core::profile::{
    Action, Band, ChannelSel, HostAccess, Network, Policy, Profile, Radio, RadioMatch, Role, Zone, ZoneKind,
};
use axross_wifi_core::t;
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2, pos2, vec2};

use crate::theme::{self, Palette};

pub const NODE_W: f32 = 200.0;
pub const NODE_H: f32 = 66.0;
const PORT_R: f32 = 7.0;
const COLUMNS: [f32; 4] = [40.0, 320.0, 600.0, 880.0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Radio,
    Network,
    Zone,
    Uplink,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    /// `radio:ID`, `network:ID`, `zone:ID` (also the layout key and the
    /// subject of the plan's findings).
    pub key: String,
    pub id: String,
    pub kind: Kind,
    /// Top-left corner in canvas coordinates.
    pub pos: Pos2,
    pub title: String,
    pub subtitle: String,
}

impl Node {
    pub fn rect(&self) -> Rect {
        Rect::from_min_size(self.pos, vec2(NODE_W, NODE_H))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Port {
    /// A network's left port: to its radio.
    NetRadio,
    /// A network's right port: to its zone.
    NetZone,
    /// A zone's right port: a policy to another zone or an uplink.
    ZoneOut,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Edge {
    RadioNet { radio: String, net: String },
    NetZone { net: String, zone: String },
    Policy { from: String, to: String, action: Action },
}

fn role_word(r: Role) -> String {
    match r {
        Role::Ap => t!("canvas.role.ap"),
        Role::Station => t!("canvas.role.station"),
        Role::Mesh => t!("canvas.role.mesh"),
        Role::Ibss => t!("canvas.role.ibss"),
    }
}

/// The nodes of a profile, positioned from its layout or in columns.
pub fn nodes(p: &Profile, caps: Option<&SystemCaps>) -> Vec<Node> {
    let mut v = Vec::new();
    let mut col_y = [40.0f32; 4];
    let mut place = |key: &str, col: usize| -> Pos2 {
        if let Some([x, y]) = p.layout.get(key) {
            return pos2(*x, *y);
        }
        let y = col_y[col];
        col_y[col] += NODE_H + 28.0;
        pos2(COLUMNS[col], y)
    };
    for r in &p.radios {
        let key = format!("radio:{}", r.id);
        let phy = caps.and_then(|c| axross_wifi_core::plan::match_radio(r, c).ok());
        let mut sub = match phy {
            Some(ph) => match &ph.device.driver {
                Some(d) => format!("{} · {d}", ph.name),
                None => ph.name.clone(),
            },
            None => t!("canvas.radio.not_found"),
        };
        let aps = p.networks.iter().filter(|n| n.enabled && n.radio == r.id && n.role == Role::Ap).count();
        if let Some(ph) = phy {
            sub.push_str(&format!(" · AP {aps}/{}", ph.assess().max_ap));
        }
        let channel = match r.channel {
            ChannelSel::Auto => "auto".to_string(),
            ChannelSel::Fixed(n) => n.to_string(),
        };
        let pos = place(&key, 0);
        v.push(Node {
            key,
            id: r.id.clone(),
            kind: Kind::Radio,
            pos,
            title: format!("{} · {} ch {channel}", r.id, r.band.label()),
            subtitle: sub,
        });
    }
    for n in &p.networks {
        let key = format!("network:{}", n.id);
        let pos = place(&key, 1);
        v.push(Node {
            key,
            id: n.id.clone(),
            kind: Kind::Network,
            pos,
            title: format!(
                "{} {}{}",
                role_word(n.role),
                shown(&n.ssid),
                if n.enabled { String::new() } else { format!(" ({})", t!("canvas.net.off")) }
            ),
            subtitle: n.security.mode.label().to_string(),
        });
    }
    for z in &p.zones {
        let key = format!("zone:{}", z.id);
        let (kind, col) = if z.kind == ZoneKind::Uplink { (Kind::Uplink, 3) } else { (Kind::Zone, 2) };
        let pos = place(&key, col);
        let members: Vec<String> = p
            .networks
            .iter()
            .filter(|n| n.zone == z.id)
            .map(|n| n.id.clone())
            .chain(z.interfaces.iter().cloned())
            .collect();
        v.push(Node {
            key,
            id: z.id.clone(),
            kind,
            pos,
            title: format!(
                "{} {}",
                if kind == Kind::Uplink { t!("canvas.zone.uplink") } else { t!("canvas.zone.zone") },
                z.id
            ),
            subtitle: if members.is_empty() { t!("canvas.zone.empty") } else { members.join(", ") },
        });
    }
    v
}

pub fn edges(p: &Profile) -> Vec<Edge> {
    let mut v = Vec::new();
    for n in &p.networks {
        if p.radio(&n.radio).is_some() {
            v.push(Edge::RadioNet { radio: n.radio.clone(), net: n.id.clone() });
        }
        if p.zone(&n.zone).is_some() {
            v.push(Edge::NetZone { net: n.id.clone(), zone: n.zone.clone() });
        }
    }
    for x in &p.policies {
        v.push(Edge::Policy { from: x.from.clone(), to: x.to.clone(), action: x.action });
    }
    v
}

/// The canvas position of a port.
pub fn port_pos(n: &Node, port: Port) -> Pos2 {
    let r = n.rect();
    match port {
        Port::NetRadio => pos2(r.left(), r.center().y),
        Port::NetZone | Port::ZoneOut => pos2(r.right(), r.center().y),
    }
}

/// The ports a node has.
pub fn ports(n: &Node) -> &'static [Port] {
    match n.kind {
        Kind::Network => &[Port::NetRadio, Port::NetZone],
        Kind::Zone | Kind::Uplink => &[Port::ZoneOut],
        Kind::Radio => &[],
    }
}

/// The topmost node at a canvas position.
pub fn hit_node(nodes: &[Node], p: Pos2) -> Option<usize> {
    nodes.iter().rposition(|n| n.rect().contains(p))
}

pub fn hit_port(nodes: &[Node], p: Pos2, radius: f32) -> Option<(usize, Port)> {
    for (i, n) in nodes.iter().enumerate().rev() {
        for port in ports(n) {
            if port_pos(n, *port).distance(p) <= radius {
                return Some((i, *port));
            }
        }
    }
    None
}

/// What a wire from `from`'s `port` dropped on `to` does to the profile.
pub fn connect(p: &mut Profile, from: &Node, port: Port, to: &Node) -> Result<String, String> {
    match (port, to.kind) {
        (Port::NetRadio, Kind::Radio) => {
            let n = p.networks.iter_mut().find(|n| n.id == from.id).ok_or_else(|| t!("canvas.err.no_network"))?;
            n.radio = to.id.clone();
            Ok(t!("canvas.msg.uses_radio", net = from.id.as_str(), radio = to.id.as_str()))
        }
        (Port::NetZone, Kind::Zone | Kind::Uplink) => {
            let n = p.networks.iter_mut().find(|n| n.id == from.id).ok_or_else(|| t!("canvas.err.no_network"))?;
            n.zone = to.id.clone();
            Ok(t!("canvas.msg.in_zone", net = from.id.as_str(), zone = to.id.as_str()))
        }
        (Port::ZoneOut, Kind::Zone | Kind::Uplink) => {
            if from.id == to.id {
                return Err(t!("canvas.err.same_zone"));
            }
            if p.policies.iter().any(|x| x.from == from.id && x.to == to.id) {
                return Err(t!("canvas.err.policy_exists", from = from.id.as_str(), to = to.id.as_str()));
            }
            let action = if to.kind == Kind::Uplink { Action::Internet } else { Action::Allow };
            p.policies.push(Policy { from: from.id.clone(), to: to.id.clone(), action });
            Ok(t!("canvas.msg.policy", from = from.id.as_str(), to = to.id.as_str(), action = action.label()))
        }
        _ => Err(t!("canvas.err.no_connect")),
    }
}

/// Remove a node (refused while others depend on it).
pub fn remove(p: &mut Profile, key: &str) -> Result<String, String> {
    let (kind, id) = key.split_once(':').ok_or_else(|| t!("canvas.err.bad_node"))?;
    match kind {
        "radio" => {
            if p.networks.iter().any(|n| n.radio == id) {
                return Err(t!("canvas.err.radio_in_use", id = id));
            }
            p.radios.retain(|r| r.id != id);
        }
        "network" => p.networks.retain(|n| n.id != id),
        "zone" => {
            if p.networks.iter().any(|n| n.zone == id) {
                return Err(t!("canvas.err.zone_in_use", id = id));
            }
            p.zones.retain(|z| z.id != id);
            p.policies.retain(|x| x.from != id && x.to != id);
        }
        _ => return Err(t!("canvas.err.bad_node")),
    }
    p.layout.remove(key);
    Ok(t!("canvas.msg.removed", key = key))
}

fn free_id(p: &Profile, base: &str) -> String {
    for i in 1.. {
        let id = format!("{base}{i}");
        if p.radio(&id).is_none() && p.network(&id).is_none() && p.zone(&id).is_none() {
            return id;
        }
    }
    unreachable!()
}

/// What the palette adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewNode {
    Network(Role),
    Zone,
    Uplink,
    /// A radio for a detected phy.
    Radio,
}

/// Add a node with sensible defaults; returns its key.
pub fn add(p: &mut Profile, what: NewNode, phy_name: Option<&str>, at: Pos2) -> String {
    let key = match what {
        NewNode::Network(role) => {
            let id = free_id(
                p,
                match role {
                    Role::Ap => "ap",
                    Role::Station => "uplink",
                    Role::Mesh => "mesh",
                    Role::Ibss => "adhoc",
                },
            );
            let radio = p.radios.first().map(|r| r.id.clone()).unwrap_or_default();
            let zone = p
                .zones
                .iter()
                .find(|z| (z.kind == ZoneKind::Uplink) == (role == Role::Station))
                .map(|z| z.id.clone())
                .unwrap_or_default();
            let ssid = match role {
                Role::Station => "uplink-ssid".to_string(),
                _ => format!("axross-{id}"),
            };
            let mut n = Network::new(&id, role, &radio, &ssid, &zone);
            if role == Role::Ap {
                n.security.mode = axross_wifi_core::profile::SecMode::Wpa2Wpa3;
                n.security.secret = Some(format!("{id}-psk"));
            }
            p.networks.push(n);
            format!("network:{id}")
        }
        NewNode::Zone | NewNode::Uplink => {
            let up = what == NewNode::Uplink;
            let id = free_id(p, if up { "wan" } else { "zone" });
            p.zones.push(Zone {
                id: id.clone(),
                kind: if up { ZoneKind::Uplink } else { ZoneKind::Internal },
                interfaces: Vec::new(),
                host_access: HostAccess::None,
            });
            format!("zone:{id}")
        }
        NewNode::Radio => {
            let id = free_id(p, "r");
            p.radios.push(Radio {
                id: id.clone(),
                matcher: RadioMatch { phy: phy_name.map(str::to_string), ..RadioMatch::default() },
                band: Band::G2,
                channel: ChannelSel::Auto,
                width: 20,
                country: None,
                dfs: false,
                allow_uplink_takeover: false,
                force_session_takeover: false,
                release_from_iwd: false,
            });
            format!("radio:{id}")
        }
    };
    p.layout.insert(key.clone(), [at.x, at.y]);
    key
}

/// The canvas's view state (not saved).
#[derive(Default)]
pub struct CanvasState {
    pub pan: Vec2,
    pub zoom: f32,
    pub selected: Option<String>,
    pub selected_edge: Option<(String, String)>,
    drag: Option<Drag>,
    pub message: Option<String>,
}

enum Drag {
    Node { key: String, grab: Vec2 },
    Wire { from: usize, port: Port, to: Pos2 },
    Pan,
}

fn action_color(p: &Palette, a: Action) -> Color32 {
    match a {
        Action::Allow => p.ok,
        Action::Nat | Action::Internet => p.accent,
        Action::Deny => p.bad,
    }
}

fn action_short(a: Action) -> String {
    match a {
        Action::Allow => t!("canvas.action.allow"),
        Action::Nat => t!("canvas.action.nat"),
        Action::Internet => t!("canvas.action.internet"),
        Action::Deny => t!("canvas.action.deny"),
    }
}

fn wire(painter: &egui::Painter, a: Pos2, b: Pos2, stroke: Stroke) {
    let dx = ((b.x - a.x).abs() * 0.5).max(40.0);
    let shape = egui::epaint::CubicBezierShape::from_points_stroke(
        [a, pos2(a.x + dx, a.y), pos2(b.x - dx, b.y), b],
        false,
        Color32::TRANSPARENT,
        stroke,
    );
    painter.add(shape);
}

/// Draw the canvas and handle input. Returns true when the profile changed.
pub fn show(
    ui: &mut egui::Ui,
    st: &mut CanvasState,
    profile: &mut Profile,
    plan: Option<&Plan>,
    caps: Option<&SystemCaps>,
) -> bool {
    if st.zoom <= 0.0 {
        st.zoom = 1.0;
    }
    let pal = *theme::of(ui);
    let (resp, painter) = ui.allocate_painter(ui.available_size(), Sense::click_and_drag());
    let origin = resp.rect.min.to_vec2() + st.pan;
    let zoom = st.zoom;
    let to_screen = |p: Pos2| pos2(p.x * zoom, p.y * zoom) + origin;
    let to_canvas = |p: Pos2| {
        let q = p - origin;
        pos2(q.x / zoom, q.y / zoom)
    };
    painter.rect_filled(resp.rect, CornerRadius::ZERO, pal.paper3);
    // a quiet grid
    let step = 40.0 * zoom;
    if step > 8.0 {
        let mut x = resp.rect.left() + origin.x.rem_euclid(step) - resp.rect.left().rem_euclid(step);
        while x < resp.rect.right() {
            painter.line_segment([pos2(x, resp.rect.top()), pos2(x, resp.rect.bottom())], Stroke::new(1.0, pal.paper));
            x += step;
        }
        let mut y = resp.rect.top() + origin.y.rem_euclid(step) - resp.rect.top().rem_euclid(step);
        while y < resp.rect.bottom() {
            painter.line_segment([pos2(resp.rect.left(), y), pos2(resp.rect.right(), y)], Stroke::new(1.0, pal.paper));
            y += step;
        }
    }
    let ns = nodes(profile, caps);
    let es = edges(profile);
    let by_key = |k: &str| ns.iter().find(|n| n.key == k);
    let mut changed = false;

    // edges
    let mut edge_labels: Vec<(Rect, String, String)> = Vec::new();
    for e in &es {
        match e {
            Edge::RadioNet { radio, net } => {
                if let (Some(a), Some(b)) = (by_key(&format!("radio:{radio}")), by_key(&format!("network:{net}"))) {
                    let from = pos2(a.rect().right(), a.rect().center().y);
                    wire(
                        &painter,
                        to_screen(from),
                        to_screen(port_pos(b, Port::NetRadio)),
                        Stroke::new(1.5, pal.rule2),
                    );
                }
            }
            Edge::NetZone { net, zone } => {
                if let (Some(a), Some(b)) = (by_key(&format!("network:{net}")), by_key(&format!("zone:{zone}"))) {
                    let to = pos2(b.rect().left(), b.rect().center().y);
                    wire(&painter, to_screen(port_pos(a, Port::NetZone)), to_screen(to), Stroke::new(1.5, pal.rule2));
                }
            }
            Edge::Policy { from, to, action } => {
                if let (Some(a), Some(b)) = (by_key(&format!("zone:{from}")), by_key(&format!("zone:{to}"))) {
                    let s = to_screen(port_pos(a, Port::ZoneOut));
                    let t = to_screen(pos2(b.rect().left(), b.rect().center().y));
                    let selected = st.selected_edge.as_ref() == Some(&(from.clone(), to.clone()));
                    let c = action_color(&pal, *action);
                    wire(&painter, s, t, Stroke::new(if selected { 3.5 } else { 2.0 }, c));
                    let mid = pos2((s.x + t.x) / 2.0, (s.y + t.y) / 2.0);
                    let galley =
                        painter.layout_no_wrap(action_short(*action), FontId::proportional(12.0 * zoom.max(0.7)), c);
                    let r = Rect::from_center_size(mid, galley.size() + vec2(12.0, 6.0));
                    painter.rect(
                        r,
                        CornerRadius::same(theme::RADIUS_CHIP),
                        pal.paper2,
                        Stroke::new(1.0, c),
                        StrokeKind::Inside,
                    );
                    painter.galley(r.center() - galley.size() / 2.0, galley, c);
                    edge_labels.push((r, from.clone(), to.clone()));
                }
            }
        }
    }

    // nodes
    let errors_of = |key: &str| -> Vec<String> {
        plan.map(|pl| {
            pl.diags.iter().filter(|d| d.subject == key && d.level == Level::Error).map(|d| d.message.clone()).collect()
        })
        .unwrap_or_default()
    };
    let mut hover_text: Option<String> = None;
    let pointer = resp.hover_pos();
    for n in &ns {
        let r = Rect::from_min_max(to_screen(n.rect().min), to_screen(n.rect().max));
        let errs = errors_of(&n.key);
        let selected = st.selected.as_deref() == Some(n.key.as_str());
        let stroke = if !errs.is_empty() {
            Stroke::new(2.0, pal.bad)
        } else if selected {
            Stroke::new(2.0, pal.accent)
        } else {
            Stroke::new(1.0, pal.rule2)
        };
        let fill = match n.kind {
            Kind::Radio => pal.cool_soft,
            Kind::Network => pal.paper2,
            Kind::Zone => pal.paper,
            Kind::Uplink => pal.accent_soft,
        };
        painter.rect(r, CornerRadius::same(theme::RADIUS_PANEL), fill, stroke, StrokeKind::Inside);
        let fs = 13.0 * zoom;
        if fs >= 6.0 {
            painter.text(
                r.left_top() + vec2(10.0, 8.0) * zoom,
                Align2::LEFT_TOP,
                &n.title,
                FontId::proportional(fs),
                pal.ink,
            );
            let sub_color = if n.kind == Kind::Radio { pal.cool } else { pal.muted };
            painter.text(
                r.left_top() + vec2(10.0, 30.0) * zoom,
                Align2::LEFT_TOP,
                clip(&n.subtitle, 25),
                FontId::monospace(11.0 * zoom),
                sub_color,
            );
            if !errs.is_empty() {
                painter.text(
                    r.left_top() + vec2(10.0, 47.0) * zoom,
                    Align2::LEFT_TOP,
                    t!("canvas.problems", count = errs.len()),
                    FontId::proportional(11.0 * zoom),
                    pal.bad,
                );
            }
        }
        for port in ports(n) {
            let c = to_screen(port_pos(n, *port));
            painter.circle(c, PORT_R * zoom, pal.paper2, Stroke::new(1.5, pal.accent));
        }
        if let Some(pp) = pointer
            && r.contains(pp)
            && !errs.is_empty()
        {
            hover_text = Some(errs.join("\n"));
        }
    }

    // input
    let ptr = ui.input(|i| i.pointer.clone());
    if let Some(pp) = ptr.interact_pos().filter(|p| resp.rect.contains(*p) || st.drag.is_some()) {
        let cp = to_canvas(pp);
        if ptr.primary_pressed() && resp.rect.contains(pp) {
            st.selected_edge = None;
            if let Some((i, port)) = hit_port(&ns, cp, PORT_R + 3.0) {
                st.drag = Some(Drag::Wire { from: i, port, to: cp });
            } else if let Some(i) = hit_node(&ns, cp) {
                st.selected = Some(ns[i].key.clone());
                st.drag = Some(Drag::Node { key: ns[i].key.clone(), grab: cp - ns[i].pos });
            } else if let Some((_, f, t)) = edge_labels.iter().find(|(r, _, _)| r.contains(pp)) {
                st.selected_edge = Some((f.clone(), t.clone()));
                st.selected = None;
            } else {
                st.selected = None;
                st.drag = Some(Drag::Pan);
            }
        }
        if ptr.middle_down() && st.drag.is_none() {
            st.drag = Some(Drag::Pan);
        }
        match &mut st.drag {
            Some(Drag::Node { key, grab }) => {
                if ptr.primary_down() {
                    let p = cp - *grab;
                    profile.layout.insert(key.clone(), [p.x.round(), p.y.round()]);
                    changed = true;
                }
            }
            Some(Drag::Wire { from, port, to }) => {
                *to = cp;
                let a = to_screen(port_pos(&ns[*from], *port));
                wire(&painter, a, pp, Stroke::new(2.0, pal.accent));
            }
            Some(Drag::Pan) => st.pan += ptr.delta(),
            None => {}
        }
        if ptr.any_released() {
            if let Some(Drag::Wire { from, port, to }) = st.drag.take() {
                if let Some(j) = hit_node(&ns, to) {
                    match connect(profile, &ns[from], port, &ns[j]) {
                        Ok(m) => {
                            st.message = Some(m);
                            changed = true;
                        }
                        Err(e) => st.message = Some(e),
                    }
                }
            } else {
                st.drag = None;
            }
        }
    }
    if resp.hovered() {
        let (scroll, ctrl) = ui.input(|i| (i.smooth_scroll_delta, i.modifiers.command));
        if ctrl && scroll.y != 0.0 {
            let old = st.zoom;
            st.zoom = (st.zoom * (1.0 + scroll.y * 0.002)).clamp(0.4, 2.5);
            if let Some(pp) = pointer {
                let anchor = pp.to_vec2() - resp.rect.min.to_vec2() - st.pan;
                st.pan -= anchor * (st.zoom / old - 1.0);
            }
        } else if scroll != Vec2::ZERO {
            st.pan += scroll;
        }
    }
    if let Some(t) = hover_text {
        resp.clone().on_hover_text(t);
    }
    // delete the selection
    let del = ui.input(|i| i.key_pressed(egui::Key::Delete));
    if del && resp.hovered() {
        if let Some(k) = st.selected.clone() {
            match remove(profile, &k) {
                Ok(m) => {
                    st.message = Some(m);
                    st.selected = None;
                    changed = true;
                }
                Err(e) => st.message = Some(e),
            }
        } else if let Some((f, t)) = st.selected_edge.take() {
            profile.policies.retain(|x| !(x.from == f && x.to == t));
            changed = true;
        }
    }
    // the selected policy edge: change its action
    if let Some((f, t)) = st.selected_edge.clone()
        && let Some((r, _, _)) = edge_labels.iter().find(|(_, a, b)| *a == f && *b == t)
    {
        egui::Area::new(egui::Id::unique("axw-edge-menu")).fixed_pos(r.right_bottom() + vec2(4.0, 4.0)).show(
            ui.ctx(),
            |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.label(egui::RichText::new(format!("{f} -> {t}")).strong());
                    let uplink = profile.zone(&t).is_some_and(|z| z.kind == ZoneKind::Uplink);
                    let mut choices = vec![Action::Allow, Action::Deny];
                    if uplink {
                        choices = vec![Action::Internet, Action::Nat, Action::Allow, Action::Deny];
                    }
                    for a in choices {
                        let cur = profile.policies.iter().find(|x| x.from == f && x.to == t).map(|x| x.action);
                        if ui.selectable_label(cur == Some(a), a.label()).clicked()
                            && let Some(x) = profile.policies.iter_mut().find(|x| x.from == f && x.to == t)
                        {
                            x.action = a;
                            changed = true;
                        }
                    }
                    if ui.button(t!("canvas.remove_policy")).clicked() {
                        profile.policies.retain(|x| !(x.from == f && x.to == t));
                        st.selected_edge = None;
                        changed = true;
                    }
                });
            },
        );
    }
    changed
}

/// An SSID for a label: control characters escaped (they would break the
/// line or show as nothing).
pub fn shown(ssid: &str) -> String {
    ssid.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect()
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axross_wifi_core::fixtures;

    fn profile() -> Profile {
        Profile::from_toml(fixtures::PROFILE).unwrap()
    }

    #[test]
    fn labels_escape_control_characters() {
        assert_eq!(shown("Lab \"#1\"\nx"), "Lab \"#1\"\\nx");
        assert_eq!(shown("Caf\u{e9}"), "Caf\u{e9}");
        let ns = nodes(&profile(), Some(&fixtures::caps3()));
        assert!(ns.iter().all(|n| !n.title.chars().any(char::is_control)));
        let r1 = ns.iter().find(|n| n.key == "radio:r1").unwrap();
        assert!(!r1.subtitle.contains("·  ·"), "no empty driver: {}", r1.subtitle);
    }

    #[test]
    fn nodes_and_edges() {
        let p = profile();
        let ns = nodes(&p, Some(&fixtures::caps3()));
        assert_eq!(ns.iter().filter(|n| n.kind == Kind::Radio).count(), 2);
        assert_eq!(ns.iter().filter(|n| n.kind == Kind::Uplink).count(), 2);
        let r1 = ns.iter().find(|n| n.key == "radio:r1").unwrap();
        assert!(r1.subtitle.contains("phy1") && r1.subtitle.contains("AP 2/2048"), "{}", r1.subtitle);
        // columns: radios left of networks left of zones left of uplinks
        let x = |k: &str| ns.iter().find(|n| n.key == k).unwrap().pos.x;
        assert!(
            x("radio:r1") < x("network:guest")
                && x("network:guest") < x("zone:guest")
                && x("zone:guest") < x("zone:wan")
        );
        let es = edges(&p);
        assert!(es.contains(&Edge::Policy { from: "guest".into(), to: "wan".into(), action: Action::Internet }));
        assert_eq!(es.iter().filter(|e| matches!(e, Edge::RadioNet { .. })).count(), 3);
    }

    #[test]
    fn hits_and_gestures() {
        let mut p = profile();
        let ns = nodes(&p, None);
        let g = ns.iter().position(|n| n.key == "network:guest").unwrap();
        let lab_zone = ns.iter().position(|n| n.key == "zone:lab").unwrap();
        let wan2 = ns.iter().position(|n| n.key == "zone:wan2").unwrap();
        assert_eq!(hit_node(&ns, ns[g].rect().center()), Some(g));
        assert_eq!(hit_port(&ns, port_pos(&ns[g], Port::NetZone), 3.0), Some((g, Port::NetZone)));
        // the guest network's zone port onto the lab zone
        connect(&mut p, &ns[g], Port::NetZone, &ns[lab_zone]).unwrap();
        assert_eq!(p.network("guest").unwrap().zone, "lab");
        // a zone's port onto an uplink: an internet-only policy, not twice
        connect(&mut p, &ns[lab_zone], Port::ZoneOut, &ns[wan2]).unwrap_err();
        let guest_zone = ns.iter().position(|n| n.key == "zone:guest").unwrap();
        connect(&mut p, &ns[guest_zone], Port::ZoneOut, &ns[wan2]).unwrap();
        assert!(p.policies.iter().any(|x| x.from == "guest" && x.to == "wan2" && x.action == Action::Internet));
        assert!(connect(&mut p, &ns[guest_zone], Port::ZoneOut, &ns[guest_zone]).is_err());
        assert!(connect(&mut p, &ns[g], Port::NetRadio, &ns[guest_zone]).is_err(), "a radio port goes to radios");
    }

    #[test]
    fn add_and_remove() {
        let mut p = profile();
        let k = add(&mut p, NewNode::Network(Role::Ap), None, pos2(10.0, 10.0));
        assert_eq!(k, "network:ap1");
        assert_eq!(p.layout["network:ap1"], [10.0, 10.0]);
        let n = p.network("ap1").unwrap();
        assert_eq!(n.radio, "r1");
        assert_eq!(n.zone, "guest", "an AP goes to the first internal zone");
        let up = add(&mut p, NewNode::Network(Role::Station), None, pos2(0.0, 0.0));
        assert_eq!(p.network(up.split(':').nth(1).unwrap()).unwrap().zone, "wan", "a station to an uplink zone");
        assert!(remove(&mut p, "radio:r1").is_err(), "networks use it");
        assert!(remove(&mut p, "zone:guest").is_err());
        remove(&mut p, "network:ap1").unwrap();
        assert!(!p.layout.contains_key("network:ap1"));
        let r = add(&mut p, NewNode::Radio, Some("phy0"), pos2(0.0, 0.0));
        assert_eq!(p.radio(r.split(':').nth(1).unwrap()).unwrap().matcher.phy.as_deref(), Some("phy0"));
        remove(&mut p, &r).unwrap();
    }

    /// The canvas in a real egui frame (no renderer): a wire dragged from
    /// the guest zone's port onto the second uplink makes a policy.
    #[test]
    fn drag_a_policy_in_egui() {
        let ctx = egui::Context::default();
        let mut p = profile();
        p.policies.clear();
        let mut st = CanvasState::default();
        let ns = nodes(&p, None);
        let from = port_pos(ns.iter().find(|n| n.key == "zone:guest").unwrap(), Port::ZoneOut);
        let to = ns.iter().find(|n| n.key == "zone:wan2").unwrap().rect().center();
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(1400.0, 900.0));
        let mut frame = |events: Vec<egui::Event>| {
            let input = egui::RawInput { screen_rect: Some(screen), events, ..Default::default() };
            let mut changed = false;
            ctx.run_ui(input, |ui| {
                egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| {
                    changed |= show(ui, &mut st, &mut p, None, None);
                });
            })
            .drop_without_applying_deltas();
            changed
        };
        frame(vec![]);
        // the canvas starts at the panel's top-left (no frame margin)
        frame(vec![egui::Event::PointerMoved(from)]);
        frame(vec![egui::Event::PointerButton {
            pos: from,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: Default::default(),
        }]);
        frame(vec![egui::Event::PointerMoved(to)]);
        let changed = frame(vec![egui::Event::PointerButton {
            pos: to,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: Default::default(),
        }]);
        assert!(changed, "{:?}", st.message);
        assert!(p.policies.iter().any(|x| x.from == "guest" && x.to == "wan2"), "{:?}", st.message);
    }
}
