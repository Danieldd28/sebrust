pub mod audio;
pub use audio::*;

use glib::variant::ObjectPath;
use glib::{ToVariant, Variant, VariantDict, VariantTy};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::process::Command;
use std::sync::{Arc, Mutex};
use x11rb::connection::Connection as X11Connection;
use x11rb::protocol::xkb::{self, ConnectionExt as XkbConnectionExt};
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as X11ConnectionExt, ModMask};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BatteryState {
    pub available: bool,
    pub power_connected: bool,
    pub charging: bool,
    pub percentage: i32,
    pub time_remaining: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyboardLayoutState {
    pub current_short_name: String,
    pub current_long_name: String,
    pub available_layouts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WifiNetwork {
    pub ssid: String,
    pub signal_percent: i32,
    pub active: bool,
    #[serde(default)]
    pub secured: bool,
    #[serde(default)]
    pub saved: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkState {
    pub available: bool,
    pub kind: i32,
    pub status: i32,
    pub active_connection: String,
    pub networks: Vec<WifiNetwork>,
}

fn run_cmd(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn dbus_system() -> Option<gio::DBusConnection> {
    gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE).ok()
}

fn dbus_session() -> Option<gio::DBusConnection> {
    gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()
}

fn dbus_call(
    conn: &gio::DBusConnection,
    dest: &str,
    path: &str,
    iface: &str,
    method: &str,
    params: Option<&Variant>,
) -> Option<Variant> {
    conn.call_sync(
        Some(dest),
        path,
        iface,
        method,
        params,
        None,
        gio::DBusCallFlags::NONE,
        3000,
        gio::Cancellable::NONE,
    )
    .ok()
}

fn dbus_get_prop(
    conn: &gio::DBusConnection,
    dest: &str,
    path: &str,
    iface: &str,
    prop: &str,
) -> Option<Variant> {
    let args = (iface, prop).to_variant();
    let reply = dbus_call(
        conn,
        dest,
        path,
        "org.freedesktop.DBus.Properties",
        "Get",
        Some(&args),
    )?;
    let boxed = reply.child_value(0);
    Some(boxed.as_variant().unwrap_or(boxed))
}

fn dbus_get_all_props(
    conn: &gio::DBusConnection,
    dest: &str,
    path: &str,
    iface: &str,
) -> Option<VariantDict> {
    let args = (iface,).to_variant();
    let reply = dbus_call(
        conn,
        dest,
        path,
        "org.freedesktop.DBus.Properties",
        "GetAll",
        Some(&args),
    )?;
    let dict_var = reply.child_value(0);
    if !dict_var.is_type(VariantTy::VARDICT) {
        return None;
    }
    Some(VariantDict::new(Some(&dict_var)))
}

fn lookup_nested_dict(map: &Variant, key: &str) -> Option<VariantDict> {
    let n = map.n_children();
    for i in 0..n {
        let entry = map.child_value(i);
        if entry.n_children() < 2 {
            continue;
        }
        let k_var = entry.child_value(0);
        if k_var.str() == Some(key) {
            let val = entry.child_value(1);
            if val.is_type(VariantTy::VARDICT) {
                return Some(VariantDict::new(Some(&val)));
            }
            return None;
        }
    }
    None
}

fn nested_dict_contains(map: &Variant, key: &str) -> bool {
    let n = map.n_children();
    for i in 0..n {
        let entry = map.child_value(i);
        if entry.n_children() >= 1 && entry.child_value(0).str() == Some(key) {
            return true;
        }
    }
    false
}

fn make_section_entry(key: &str, dict: Variant) -> Variant {
    Variant::from_dict_entry(&key.to_variant(), &dict)
}

fn variant_to_obj_paths(v: &Variant) -> Vec<String> {
    let mut out = Vec::new();
    let n = v.n_children();
    for i in 0..n {
        let child = v.child_value(i);
        if let Some(s) = child.str() {
            out.push(s.to_string());
        }
    }
    out
}

fn variant_to_bytes(v: &Variant) -> Vec<u8> {
    if let Some(bytes) = v.fixed_array::<u8>().ok() {
        return bytes.to_vec();
    }
    let n = v.n_children();
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        if let Some(b) = v.child_value(i).get::<u8>() {
            out.push(b);
        }
    }
    out
}

fn format_minutes(mins: i64) -> String {
    if mins <= 0 {
        return String::new();
    }
    if mins >= 60 {
        let h = mins as f64 / 60.0;
        format!("{h:.1} hours")
    } else {
        format!("{mins} minutes")
    }
}

fn read_sysfs_u64(dir: &std::path::Path, file: &str) -> Option<u64> {
    fs::read_to_string(dir.join(file))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn query_battery_sysfs() -> Option<BatteryState> {
    let rd = fs::read_dir("/sys/class/power_supply").ok()?;
    let mut state = BatteryState::default();
    let mut mains_online = None;

    for entry in rd.flatten() {
        let path = entry.path();
        let kind = fs::read_to_string(path.join("type")).unwrap_or_default();
        let kind = kind.trim();
        let scope = fs::read_to_string(path.join("scope")).unwrap_or_default();
        if scope.trim().eq_ignore_ascii_case("Device") {
            continue;
        }
        if kind.eq_ignore_ascii_case("Mains") {
            if let Ok(online) = fs::read_to_string(path.join("online")) {
                let is_on = online.trim() == "1";
                mains_online = Some(mains_online.unwrap_or(false) || is_on);
            }
            continue;
        }
        if !kind.eq_ignore_ascii_case("Battery") || state.available {
            continue;
        }
        let present = fs::read_to_string(path.join("present"))
            .map(|s| s.trim() != "0")
            .unwrap_or(true);
        if !present {
            continue;
        }
        let cap = read_sysfs_u64(&path, "capacity").or_else(|| {
            let now = read_sysfs_u64(&path, "energy_now")
                .or_else(|| read_sysfs_u64(&path, "charge_now"))?;
            let full = read_sysfs_u64(&path, "energy_full")
                .or_else(|| read_sysfs_u64(&path, "charge_full"))?;
            (full > 0).then(|| (now.saturating_mul(100) / full).min(100))
        });
        let Some(pct) = cap else { continue };
        let status = fs::read_to_string(path.join("status")).unwrap_or_default();
        let st = status.trim();
        state.available = true;
        state.percentage = (pct as i32).clamp(0, 100);
        state.charging = st.eq_ignore_ascii_case("Charging");
        state.power_connected = state.charging
            || st.eq_ignore_ascii_case("Full")
            || st.eq_ignore_ascii_case("Not charging");

        if let Some(rate) = read_sysfs_u64(&path, "power_now")
            .or_else(|| read_sysfs_u64(&path, "current_now"))
        {
            if rate > 0 {
                let now = read_sysfs_u64(&path, "energy_now")
                    .or_else(|| read_sysfs_u64(&path, "charge_now"));
                let full = read_sysfs_u64(&path, "energy_full")
                    .or_else(|| read_sysfs_u64(&path, "charge_full"));
                let rem_mins = if state.charging {
                    now.zip(full)
                        .and_then(|(n, f)| f.checked_sub(n))
                        .map(|diff| ((diff as f64 / rate as f64) * 60.0).round() as i64)
                } else {
                    now.map(|n| ((n as f64 / rate as f64) * 60.0).round() as i64)
                };
                if let Some(m) = rem_mins {
                    state.time_remaining = format_minutes(m);
                }
            }
        }
    }

    if let Some(on) = mains_online {
        state.power_connected = on;
    }
    state.available.then_some(state)
}

fn query_battery_upower_dbus() -> Option<BatteryState> {
    let conn = dbus_system()?;
    let props = dbus_get_all_props(
        &conn,
        "org.freedesktop.UPower",
        "/org/freedesktop/UPower/devices/DisplayDevice",
        "org.freedesktop.UPower.Device",
    )?;
    let is_present = props.lookup::<bool>("IsPresent").ok().flatten().unwrap_or(false);
    if !is_present {
        return None;
    }
    let pct = props
        .lookup::<f64>("Percentage")
        .ok()
        .flatten()
        .map(|p| p.round() as i32)
        .unwrap_or(0)
        .clamp(0, 100);
    let up_state = props.lookup::<u32>("State").ok().flatten().unwrap_or(0);
    let charging = up_state == 1 || up_state == 5;
    let power_connected = charging || up_state == 4;
    let secs = if charging {
        props.lookup::<i64>("TimeToFull").ok().flatten().unwrap_or(0)
    } else {
        props.lookup::<i64>("TimeToEmpty").ok().flatten().unwrap_or(0)
    };
    Some(BatteryState {
        available: true,
        power_connected,
        charging,
        percentage: pct,
        time_remaining: format_minutes(secs / 60),
    })
}

fn parse_percent_value(s: &str) -> Option<f64> {
    let pct_pos = s.find('%')?;
    let prefix = &s[..pct_pos];
    let bytes = prefix.as_bytes();
    let mut start = bytes.len();
    while start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'.') {
        start -= 1;
    }
    prefix[start..].parse::<f64>().ok()
}

pub fn parse_battery_snapshot(upower_output: &str) -> BatteryState {
    let mut next = BatteryState::default();
    if !upower_output.is_empty() {
        let mut absent = false;
        for line in upower_output.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("percentage:") {
                if let Some(pct) = parse_percent_value(trimmed) {
                    if (0.0..=100.0).contains(&pct) {
                        next.percentage = pct.round() as i32;
                        next.available = true;
                    }
                }
            } else if let Some(val) = trimmed.strip_prefix("present:") {
                absent = val.trim() == "no";
            } else if let Some(val) = trimmed.strip_prefix("state:") {
                let v = val.trim();
                next.charging = v == "charging" || v == "pending-charge";
                next.power_connected = next.charging || v == "fully-charged";
            } else if let Some(val) = trimmed
                .strip_prefix("time to empty:")
                .or_else(|| trimmed.strip_prefix("time to full:"))
            {
                next.time_remaining = val.trim().to_string();
            }
        }
        if absent {
            next.available = false;
        }
    }

    let mut found_supply = false;
    let mut online = false;
    if let Ok(entries) = fs::read_dir("/sys/class/power_supply") {
        for entry in entries.flatten() {
            if let Ok(val) = fs::read_to_string(entry.path().join("online")) {
                found_supply = true;
                online |= val.trim() == "1";
            }
        }
    }
    if found_supply {
        next.power_connected = online;
    }
    next
}

pub fn query_battery() -> BatteryState {
    if let Some(state) = query_battery_sysfs() {
        return state;
    }
    if let Some(state) = query_battery_upower_dbus() {
        return state;
    }
    let output = run_cmd("upower", &["-i", "/org/freedesktop/UPower/devices/DisplayDevice"]);
    parse_battery_snapshot(&output)
}

fn build_layout_state(raw_layouts: &str, variant: &str) -> KeyboardLayoutState {
    let available_layouts: Vec<String> = raw_layouts
        .trim()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let trimmed_var = variant.trim();
    let current_short_name = available_layouts
        .first()
        .map(|s| s.to_uppercase())
        .unwrap_or_default();
    let current_long_name = if !trimmed_var.is_empty() {
        trimmed_var.to_string()
    } else {
        available_layouts.first().cloned().unwrap_or_default()
    };
    KeyboardLayoutState {
        current_short_name,
        current_long_name,
        available_layouts,
    }
}

fn query_keyboard_dbus_locale1() -> Option<KeyboardLayoutState> {
    let conn = dbus_system()?;
    let props = dbus_get_all_props(
        &conn,
        "org.freedesktop.locale1",
        "/org/freedesktop/locale1",
        "org.freedesktop.locale1",
    )?;
    let layout = props.lookup::<String>("X11Layout").ok().flatten()?;
    if layout.trim().is_empty() {
        return None;
    }
    let variant = props
        .lookup::<String>("X11Variant")
        .ok()
        .flatten()
        .unwrap_or_default();
    Some(build_layout_state(&layout, &variant))
}

fn query_keyboard_x11() -> Option<KeyboardLayoutState> {
    let (conn, screen_num) = x11rb::connect(None).ok()?;
    let root = conn.setup().roots.get(screen_num)?.root;
    let atom = conn
        .intern_atom(true, b"_XKB_RULES_NAMES")
        .ok()?
        .reply()
        .ok()?
        .atom;
    if atom == 0 {
        return None;
    }
    let prop = conn
        .get_property(false, root, atom, AtomEnum::STRING, 0, 1024)
        .ok()?
        .reply()
        .ok()?;
    let fields: Vec<String> = prop
        .value
        .split(|&b| b == 0)
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    let layouts = fields.get(2).map(String::as_str).unwrap_or("");
    if layouts.trim().is_empty() {
        return None;
    }
    let variant = fields.get(3).map(String::as_str).unwrap_or("");
    Some(build_layout_state(layouts, variant))
}

fn parse_xorg_option<'a>(text: &'a str, option_name: &str) -> Option<&'a str> {
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("Option")
            .or_else(|| trimmed.strip_prefix("option"))
        else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(after_q1) = rest.strip_prefix('"') else {
            continue;
        };
        let Some(end_q1) = after_q1.find('"') else {
            continue;
        };
        if !after_q1[..end_q1].eq_ignore_ascii_case(option_name) {
            continue;
        }
        let after_name = after_q1[end_q1 + 1..].trim_start();
        let Some(after_q2) = after_name.strip_prefix('"') else {
            continue;
        };
        let Some(end_q2) = after_q2.find('"') else {
            continue;
        };
        return Some(&after_q2[..end_q2]);
    }
    None
}

fn query_keyboard_config_files() -> Option<KeyboardLayoutState> {
    if let Ok(rd) = fs::read_dir("/etc/X11/xorg.conf.d") {
        for entry in rd.flatten() {
            if entry.path().extension().and_then(|e| e.to_str()) == Some("conf") {
                if let Ok(txt) = fs::read_to_string(entry.path()) {
                    if let Some(layout) = parse_xorg_option(&txt, "XkbLayout") {
                        let var = parse_xorg_option(&txt, "XkbVariant").unwrap_or("");
                        let st = build_layout_state(layout, var);
                        if !st.available_layouts.is_empty() {
                            return Some(st);
                        }
                    }
                }
            }
        }
    }
    if let Ok(vc) = fs::read_to_string("/etc/vconsole.conf") {
        for line in vc.lines() {
            if let Some(val) = line.trim().strip_prefix("KEYMAP=") {
                let clean = val.trim().trim_matches('"');
                if !clean.is_empty() {
                    return Some(build_layout_state(clean, ""));
                }
            }
        }
    }
    None
}

pub fn query_keyboard_layout() -> KeyboardLayoutState {
    if let Some(st) = query_keyboard_dbus_locale1() {
        if !st.available_layouts.is_empty() {
            return st;
        }
    }
    if let Some(st) = query_keyboard_x11() {
        if !st.available_layouts.is_empty() {
            return st;
        }
    }
    if let Ok(env_layout) = std::env::var("XKB_DEFAULT_LAYOUT") {
        let st = build_layout_state(&env_layout, "");
        if !st.available_layouts.is_empty() {
            return st;
        }
    }
    if let Some(st) = query_keyboard_config_files() {
        return st;
    }
    let output = run_cmd("localectl", &["status"]);
    parse_localectl(&output)
}

pub fn parse_localectl(output: &str) -> KeyboardLayoutState {
    let mut layouts = String::new();
    let mut variant = String::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("X11 Layout:") {
            layouts = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("X11 Variant:") {
            variant = val.trim().to_string();
        }
    }
    build_layout_state(&layouts, &variant)
}

pub fn split_nmcli_fields(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut field = String::new();
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            field.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ':' {
            result.push(std::mem::take(&mut field));
        } else {
            field.push(ch);
        }
    }
    if escaped {
        field.push('\\');
    }
    result.push(field);
    result
}

pub fn parse_nmcli_network(device_output: &str, wifi_output: &str) -> NetworkState {
    let mut next = NetworkState::default();
    let mut selected_rank = -1;
    for line in device_output.lines() {
        if line.is_empty() {
            continue;
        }
        let parts = split_nmcli_fields(line);
        if parts.len() != 4 {
            continue;
        }
        let dev_type = parts[1].as_str();
        if dev_type != "wifi" && dev_type != "ethernet" {
            continue;
        }
        let status = if parts[2].starts_with("connected") {
            2
        } else if parts[2].contains("connecting") {
            1
        } else {
            0
        };
        let rank = match status {
            2 => 10,
            1 => 5,
            _ => 0,
        } + if dev_type == "wifi" { 2 } else { 1 };
        if rank <= selected_rank {
            continue;
        }
        selected_rank = rank;
        next.available = true;
        next.kind = if dev_type == "wifi" { 2 } else { 1 };
        next.active_connection = parts[3].clone();
        next.status = status;
    }

    if next.kind == 2 {
        for line in wifi_output.lines() {
            if line.is_empty() {
                continue;
            }
            let parts = split_nmcli_fields(line);
            if parts.len() != 3 || parts[1].is_empty() {
                continue;
            }
            if let Ok(signal) = parts[2].parse::<i32>() {
                if (0..=100).contains(&signal) {
                    next.networks.push(WifiNetwork {
                        ssid: parts[1].clone(),
                        signal_percent: signal,
                        active: parts[0] == "yes",
                        secured: true,
                        saved: false,
                    });
                }
            }
        }
    }
    next
}

fn nm_saved_wifi_connections(conn: &gio::DBusConnection) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(reply) = dbus_call(
        conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager/Settings",
        "org.freedesktop.NetworkManager.Settings",
        "ListConnections",
        None,
    ) else {
        return out;
    };
    let paths = variant_to_obj_paths(&reply.child_value(0));
    for p in paths {
        let Some(cfg_msg) = dbus_call(
            conn,
            "org.freedesktop.NetworkManager",
            &p,
            "org.freedesktop.NetworkManager.Settings.Connection",
            "GetSettings",
            None,
        ) else {
            continue;
        };
        if let Some(wdict) = lookup_nested_dict(&cfg_msg.child_value(0), "802-11-wireless") {
            if let Some(ssid_var) = wdict.lookup_value("ssid", None) {
                let bytes = variant_to_bytes(&ssid_var);
                let ssid = String::from_utf8_lossy(&bytes).trim_matches('\0').to_string();
                if !ssid.is_empty() {
                    out.push((ssid, p));
                }
            }
        }
    }
    out
}

fn query_network_dbus_nm() -> Option<NetworkState> {
    let conn = dbus_system()?;
    let devices_val = dbus_get_prop(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
        "AllDevices",
    )?;
    let devices = variant_to_obj_paths(&devices_val);

    let mut next = NetworkState::default();
    let mut selected_rank = -1;
    let mut selected_wifi_path: Option<String> = None;

    for dev_path in devices {
        let Some(dprops) = dbus_get_all_props(
            &conn,
            "org.freedesktop.NetworkManager",
            &dev_path,
            "org.freedesktop.NetworkManager.Device",
        ) else {
            continue;
        };
        let dev_type = dprops.lookup::<u32>("DeviceType").ok().flatten().unwrap_or(0);
        if dev_type != 1 && dev_type != 2 {
            continue;
        }
        let nm_state = dprops.lookup::<u32>("State").ok().flatten().unwrap_or(0);
        let status = if nm_state == 100 {
            2
        } else if (40..=90).contains(&nm_state) {
            1
        } else {
            0
        };
        let rank = match status {
            2 => 10,
            1 => 5,
            _ => 0,
        } + if dev_type == 2 { 2 } else { 1 };
        if rank <= selected_rank {
            continue;
        }
        selected_rank = rank;
        next.available = true;
        next.kind = if dev_type == 2 { 2 } else { 1 };
        next.status = status;
        next.active_connection = dprops
            .lookup_value("ActiveConnection", None)
            .and_then(|v| v.str().map(|s| s.to_string()))
            .filter(|ap| ap != "/")
            .and_then(|ap| {
                dbus_get_prop(
                    &conn,
                    "org.freedesktop.NetworkManager",
                    &ap,
                    "org.freedesktop.NetworkManager.Connection.Active",
                    "Id",
                )
                .and_then(|v| v.get::<String>())
            })
            .unwrap_or_default();
        if dev_type == 2 {
            selected_wifi_path = Some(dev_path);
        } else {
            selected_wifi_path = None;
        }
    }

    if let Some(wifi_dev) = selected_wifi_path {
        let saved_ssids: HashSet<String> = nm_saved_wifi_connections(&conn)
            .into_iter()
            .map(|(s, _)| s)
            .collect();
        let wprops = dbus_get_all_props(
            &conn,
            "org.freedesktop.NetworkManager",
            &wifi_dev,
            "org.freedesktop.NetworkManager.Device.Wireless",
        );
        let active_ap = wprops
            .as_ref()
            .and_then(|d| d.lookup_value("ActiveAccessPoint", None))
            .and_then(|v| v.str().map(|s| s.to_string()))
            .unwrap_or_default();

        if let Some(aps_val) = wprops
            .as_ref()
            .and_then(|d| d.lookup_value("AccessPoints", None))
        {
            let aps = variant_to_obj_paths(&aps_val);
            let mut seen: HashMap<String, usize> = HashMap::new();
            for ap_str in aps {
                let Some(ap_props) = dbus_get_all_props(
                    &conn,
                    "org.freedesktop.NetworkManager",
                    &ap_str,
                    "org.freedesktop.NetworkManager.AccessPoint",
                ) else {
                    continue;
                };
                let ssid_bytes = ap_props
                    .lookup_value("Ssid", None)
                    .map(|v| variant_to_bytes(&v))
                    .unwrap_or_default();
                let ssid = String::from_utf8_lossy(&ssid_bytes)
                    .trim_matches('\0')
                    .trim()
                    .to_string();
                if ssid.is_empty() {
                    continue;
                }
                let signal = ap_props.lookup::<u8>("Strength").ok().flatten().unwrap_or(0) as i32;
                let flags = ap_props.lookup::<u32>("Flags").ok().flatten().unwrap_or(0);
                let wpa_flags = ap_props.lookup::<u32>("WpaFlags").ok().flatten().unwrap_or(0);
                let rsn_flags = ap_props.lookup::<u32>("RsnFlags").ok().flatten().unwrap_or(0);
                let secured = (flags & 0x1) != 0 || wpa_flags != 0 || rsn_flags != 0;
                let is_active = ap_str == active_ap;
                if let Some(&idx) = seen.get(&ssid) {
                    if is_active {
                        next.networks[idx].active = true;
                    }
                    if signal > next.networks[idx].signal_percent {
                        next.networks[idx].signal_percent = signal;
                    }
                    next.networks[idx].secured |= secured;
                } else {
                    let saved = saved_ssids.contains(&ssid);
                    seen.insert(ssid.clone(), next.networks.len());
                    next.networks.push(WifiNetwork {
                        ssid,
                        signal_percent: signal.clamp(0, 100),
                        active: is_active,
                        secured,
                        saved,
                    });
                }
            }
        }
        next.networks.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| b.saved.cmp(&a.saved))
                .then_with(|| b.signal_percent.cmp(&a.signal_percent))
        });
    }

    next.available.then_some(next)
}

fn query_network_sysfs_fallback() -> NetworkState {
    let mut next = NetworkState::default();
    let Ok(rd) = fs::read_dir("/sys/class/net") else {
        return next;
    };
    let wireless_proc = fs::read_to_string("/proc/net/wireless").unwrap_or_default();

    let mut best_rank = -1;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "lo" || name.starts_with("veth") || name.starts_with("docker") {
            continue;
        }
        let path = entry.path();
        let is_wifi = path.join("wireless").is_dir();
        let up = fs::read_to_string(path.join("operstate"))
            .map(|s| s.trim() == "up")
            .unwrap_or(false);
        let status = if up { 2 } else { 0 };
        let rank = (if up { 10 } else { 0 }) + if is_wifi { 2 } else { 1 };
        if rank > best_rank {
            best_rank = rank;
            next.available = true;
            next.kind = if is_wifi { 2 } else { 1 };
            next.status = status;
            next.active_connection = if up { name.clone() } else { String::new() };
        }
        if is_wifi && up {
            let mut sig_pct = 75;
            for line in wireless_proc.lines().skip(2) {
                if let Some((iface, rest)) = line.split_once(':') {
                    if iface.trim() == name {
                        if let Some(link) = rest.split_whitespace().nth(1) {
                            if let Ok(q) = link.trim_end_matches('.').parse::<f64>() {
                                sig_pct = ((q / 70.0) * 100.0).round().clamp(0.0, 100.0) as i32;
                            }
                        }
                    }
                }
            }
            next.networks.push(WifiNetwork {
                ssid: name,
                signal_percent: sig_pct,
                active: true,
                secured: true,
                saved: true,
            });
        }
    }
    next
}

fn dbm_hundredths_to_percent(rssi: i16) -> i32 {
    let dbm = (rssi as f64) / 100.0;
    ((dbm + 100.0) * 2.0).round().clamp(0.0, 100.0) as i32
}

fn iwd_managed_objects(conn: &gio::DBusConnection) -> Option<Variant> {
    let reply = dbus_call(
        conn,
        "net.connman.iwd",
        "/",
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        None,
    )?;
    Some(reply.child_value(0))
}

fn query_network_dbus_iwd() -> Option<NetworkState> {
    let conn = dbus_system()?;
    let objects = iwd_managed_objects(&conn)?;

    let mut station_path: Option<String> = None;
    let mut station_state = String::new();
    let mut net_names: HashMap<String, (String, bool)> = HashMap::new();

    for i in 0..objects.n_children() {
        let entry = objects.child_value(i);
        let path_var = entry.child_value(0);
        let Some(path_str) = path_var.str() else { continue };
        let ifaces_var = entry.child_value(1);

        if let Some(st_dict) = lookup_nested_dict(&ifaces_var, "net.connman.iwd.Station") {
            station_path = Some(path_str.to_string());
            station_state = st_dict
                .lookup::<String>("State")
                .ok()
                .flatten()
                .unwrap_or_default();
        }
        if let Some(net_dict) = lookup_nested_dict(&ifaces_var, "net.connman.iwd.Network") {
            let name = net_dict
                .lookup::<String>("Name")
                .ok()
                .flatten()
                .unwrap_or_default();
            let connected = net_dict
                .lookup::<bool>("Connected")
                .ok()
                .flatten()
                .unwrap_or(false);
            if !name.is_empty() {
                net_names.insert(path_str.to_string(), (name, connected));
            }
        }
    }

    let station = station_path?;
    let status = match station_state.as_str() {
        "connected" => 2,
        "connecting" | "roaming" => 1,
        _ => 0,
    };
    let mut next = NetworkState {
        available: true,
        kind: 2,
        status,
        active_connection: String::new(),
        networks: Vec::new(),
    };

    if let Some(ordered_msg) = dbus_call(
        &conn,
        "net.connman.iwd",
        &station,
        "net.connman.iwd.Station",
        "GetOrderedNetworks",
        None,
    ) {
        let arr = ordered_msg.child_value(0);
        for i in 0..arr.n_children() {
            let pair = arr.child_value(i);
            let obj_var = pair.child_value(0);
            let obj = obj_var.str().unwrap_or("");
            let rssi = pair.child_value(1).get::<i16>().unwrap_or(-10000);
            if let Some((ssid, connected)) = net_names.get(obj) {
                if *connected && next.active_connection.is_empty() {
                    next.active_connection = ssid.clone();
                }
                next.networks.push(WifiNetwork {
                    ssid: ssid.clone(),
                    signal_percent: dbm_hundredths_to_percent(rssi),
                    active: *connected,
                    secured: true,
                    saved: *connected,
                });
            }
        }
    }
    Some(next)
}

fn connect_wifi_dbus_iwd(ssid: &str) -> bool {
    let Some(conn) = dbus_system() else {
        return false;
    };
    let Some(objects) = iwd_managed_objects(&conn) else {
        return false;
    };
    for i in 0..objects.n_children() {
        let entry = objects.child_value(i);
        let path_var = entry.child_value(0);
        let Some(path_str) = path_var.str() else { continue };
        let ifaces_var = entry.child_value(1);
        if let Some(net_dict) = lookup_nested_dict(&ifaces_var, "net.connman.iwd.Network") {
            let name = net_dict
                .lookup::<String>("Name")
                .ok()
                .flatten()
                .unwrap_or_default();
            if name == ssid {
                return dbus_call(
                    &conn,
                    "net.connman.iwd",
                    path_str,
                    "net.connman.iwd.Network",
                    "Connect",
                    None,
                )
                .is_some();
            }
        }
    }
    false
}

pub fn query_network() -> NetworkState {
    if let Some(st) = query_network_dbus_nm() {
        return st;
    }
    if let Some(st) = query_network_dbus_iwd() {
        return st;
    }
    let dev = run_cmd(
        "nmcli",
        &["-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"],
    );
    if !dev.is_empty() {
        let wifi = run_cmd(
            "nmcli",
            &[
                "-t",
                "-f",
                "ACTIVE,SSID,SIGNAL",
                "device",
                "wifi",
                "list",
                "--rescan",
                "no",
            ],
        );
        return parse_nmcli_network(&dev, &wifi);
    }
    query_network_sysfs_fallback()
}

pub fn request_wifi_scan() {
    let Some(conn) = dbus_system() else {
        return;
    };
    if let Some(devices_val) = dbus_get_prop(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
        "AllDevices",
    ) {
        for p in variant_to_obj_paths(&devices_val) {
            if dbus_get_prop(
                &conn,
                "org.freedesktop.NetworkManager",
                &p,
                "org.freedesktop.NetworkManager.Device",
                "DeviceType",
            )
            .and_then(|v| v.get::<u32>())
                == Some(2)
            {
                let empty_dict = VariantDict::new(None).end();
                let args = Variant::tuple_from_iter([empty_dict]);
                let _ = dbus_call(
                    &conn,
                    "org.freedesktop.NetworkManager",
                    &p,
                    "org.freedesktop.NetworkManager.Device.Wireless",
                    "RequestScan",
                    Some(&args),
                );
            }
        }
    }
    if let Some(objects) = iwd_managed_objects(&conn) {
        for i in 0..objects.n_children() {
            let entry = objects.child_value(i);
            let path_var = entry.child_value(0);
            let Some(path_str) = path_var.str() else { continue };
            if nested_dict_contains(&entry.child_value(1), "net.connman.iwd.Station") {
                let _ = dbus_call(
                    &conn,
                    "net.connman.iwd",
                    path_str,
                    "net.connman.iwd.Station",
                    "Scan",
                    None,
                );
            }
        }
    }
}

fn find_best_nm_ap(conn: &gio::DBusConnection, wifi_dev: &str, ssid: &str) -> (String, &'static str) {
    let mut best_ap = "/".to_string();
    let mut best_sig = -1i32;
    let mut best_key_mgmt: &'static str = "wpa-psk";

    if let Some(aps_val) = dbus_get_prop(
        conn,
        "org.freedesktop.NetworkManager",
        wifi_dev,
        "org.freedesktop.NetworkManager.Device.Wireless",
        "AccessPoints",
    ) {
        for ap_str in variant_to_obj_paths(&aps_val) {
            let Some(ap_props) = dbus_get_all_props(
                conn,
                "org.freedesktop.NetworkManager",
                &ap_str,
                "org.freedesktop.NetworkManager.AccessPoint",
            ) else {
                continue;
            };
            let ssid_bytes = ap_props
                .lookup_value("Ssid", None)
                .map(|v| variant_to_bytes(&v))
                .unwrap_or_default();
            let cur_ssid = String::from_utf8_lossy(&ssid_bytes)
                .trim_matches('\0')
                .trim()
                .to_string();
            if cur_ssid != ssid {
                continue;
            }
            let sig = ap_props.lookup::<u8>("Strength").ok().flatten().unwrap_or(0) as i32;
            let rsn = ap_props.lookup::<u32>("RsnFlags").ok().flatten().unwrap_or(0);
            if sig > best_sig {
                best_sig = sig;
                best_ap = ap_str;
                best_key_mgmt = if (rsn & 0x400) != 0 && (rsn & 0x100) == 0 {
                    "sae"
                } else {
                    "wpa-psk"
                };
            }
        }
    }
    (best_ap, best_key_mgmt)
}

fn wait_nm_activation(
    conn: &gio::DBusConnection,
    active_path: &str,
    wifi_dev: &str,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        let ac_state = dbus_get_prop(
            conn,
            "org.freedesktop.NetworkManager",
            active_path,
            "org.freedesktop.NetworkManager.Connection.Active",
            "State",
        )
        .and_then(|v| v.get::<u32>());
        match ac_state {
            Some(2) => return Ok(()),
            Some(3) | Some(4) | None => {
                let dev_state = dbus_get_prop(
                    conn,
                    "org.freedesktop.NetworkManager",
                    wifi_dev,
                    "org.freedesktop.NetworkManager.Device",
                    "State",
                )
                .and_then(|v| v.get::<u32>())
                .unwrap_or(0);
                let reason = dbus_get_prop(
                    conn,
                    "org.freedesktop.NetworkManager",
                    wifi_dev,
                    "org.freedesktop.NetworkManager.Device",
                    "StateReason",
                )
                .and_then(|v| v.get::<(u32, u32)>())
                .map(|(_, r)| r)
                .unwrap_or(0);
                if matches!(reason, 7..=11) {
                    return Err(
                        "Authentication failed. Please check the Wi-Fi password and try again."
                            .to_string(),
                    );
                }
                if dev_state == 120 || ac_state == Some(4) || ac_state.is_none() {
                    return Err("Unable to connect to the selected Wi-Fi network.".to_string());
                }
            }
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err("Wi-Fi connection timed out.".to_string())
}

fn connect_wifi_dbus_nm(ssid: &str, password: Option<&str>) -> Result<(), String> {
    let conn = dbus_system().ok_or_else(|| "D-Bus unavailable.".to_string())?;
    let devices_val = dbus_get_prop(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
        "AllDevices",
    )
    .ok_or_else(|| "NetworkManager not active.".to_string())?;
    let devices = variant_to_obj_paths(&devices_val);
    let wifi_dev = devices
        .into_iter()
        .find(|p| {
            dbus_get_prop(
                &conn,
                "org.freedesktop.NetworkManager",
                p,
                "org.freedesktop.NetworkManager.Device",
                "DeviceType",
            )
            .and_then(|v| v.get::<u32>())
                == Some(2)
        })
        .ok_or_else(|| "No Wi-Fi adapter found.".to_string())?;

    let (ap_path_str, key_mgmt) = find_best_nm_ap(&conn, &wifi_dev, ssid);
    let specific_ap = ObjectPath::try_from(ap_path_str.as_str())
        .or_else(|_| ObjectPath::try_from("/"))
        .map_err(|e| e.to_string())?;
    let wifi_dev_obj = ObjectPath::try_from(wifi_dev.as_str()).map_err(|e| e.to_string())?;

    let saved = nm_saved_wifi_connections(&conn)
        .into_iter()
        .find(|(s, _)| s == ssid)
        .map(|(_, path)| path);

    let clean_pw = password.filter(|p| !p.is_empty());

    if let Some(saved_path) = saved {
        if let Some(pw) = clean_pw {
            if let Some(cfg_msg) = dbus_call(
                &conn,
                "org.freedesktop.NetworkManager",
                &saved_path,
                "org.freedesktop.NetworkManager.Settings.Connection",
                "GetSettings",
                None,
            ) {
                let outer_src = cfg_msg.child_value(0);
                let mut outer_entries: Vec<Variant> = Vec::new();
                let mut had_sec = false;
                for i in 0..outer_src.n_children() {
                    let entry = outer_src.child_value(i);
                    let k_var = entry.child_value(0);
                    let k = k_var.str().unwrap_or("");
                    if k == "802-11-wireless-security" {
                        had_sec = true;
                        let sec_val = entry.child_value(1);
                        let sec_dict = if sec_val.is_type(VariantTy::VARDICT) {
                            VariantDict::new(Some(&sec_val))
                        } else {
                            VariantDict::new(None)
                        };
                        sec_dict.insert("key-mgmt", &key_mgmt);
                        sec_dict.insert("psk", &pw);
                        outer_entries.push(make_section_entry(k, sec_dict.end()));
                    } else {
                        outer_entries.push(entry);
                    }
                }
                if !had_sec {
                    let sec_dict = VariantDict::new(None);
                    sec_dict.insert("key-mgmt", &key_mgmt);
                    sec_dict.insert("psk", &pw);
                    outer_entries.push(make_section_entry("802-11-wireless-security", sec_dict.end()));
                }
                let entry_ty = VariantTy::new("{sa{sv}}").unwrap();
                let updated = Variant::array_from_iter_with_type(entry_ty, outer_entries);
                let args = Variant::tuple_from_iter([updated]);
                let _ = dbus_call(
                    &conn,
                    "org.freedesktop.NetworkManager",
                    &saved_path,
                    "org.freedesktop.NetworkManager.Settings.Connection",
                    "Update",
                    Some(&args),
                );
            }
        }
        let saved_obj = ObjectPath::try_from(saved_path.as_str()).map_err(|e| e.to_string())?;
        let args = (saved_obj, wifi_dev_obj, specific_ap).to_variant();
        let active_msg = dbus_call(
            &conn,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
            "ActivateConnection",
            Some(&args),
        )
        .ok_or_else(|| "NetworkManager rejected activation.".to_string())?;
        let active_var = active_msg.child_value(0);
        if let Some(active_path) = active_var.str() {
            return wait_nm_activation(&conn, active_path, &wifi_dev);
        }
        return Ok(());
    }

    let conn_sec = VariantDict::new(None);
    conn_sec.insert("type", &"802-11-wireless");
    conn_sec.insert("id", &ssid);

    let wifi_sec = VariantDict::new(None);
    let ssid_var = Variant::array_from_fixed_array(ssid.as_bytes());
    wifi_sec.insert_value("ssid", &ssid_var);
    wifi_sec.insert("mode", &"infrastructure");

    let mut sections: Vec<Variant> = vec![
        make_section_entry("connection", conn_sec.end()),
        make_section_entry("802-11-wireless", wifi_sec.end()),
    ];

    if let Some(pw) = clean_pw {
        let sec = VariantDict::new(None);
        sec.insert("key-mgmt", &key_mgmt);
        sec.insert("psk", &pw);
        sections.push(make_section_entry("802-11-wireless-security", sec.end()));
    }

    let entry_ty = VariantTy::new("{sa{sv}}").unwrap();
    let settings_var = Variant::array_from_iter_with_type(entry_ty, sections);
    let args = Variant::tuple_from_iter([
        settings_var,
        wifi_dev_obj.to_variant(),
        specific_ap.to_variant(),
    ]);

    let reply = dbus_call(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
        "AddAndActivateConnection",
        Some(&args),
    )
    .ok_or_else(|| "Failed to add/activate Wi-Fi connection.".to_string())?;
    let active_var = reply.child_value(1);
    if let Some(active_path) = active_var.str() {
        return wait_nm_activation(&conn, active_path, &wifi_dev);
    }
    Ok(())
}

pub fn connect_wifi(ssid: &str, password: Option<&str>) -> Result<(), String> {
    let nm_running = dbus_system()
        .and_then(|c| {
            let args = ("org.freedesktop.NetworkManager",).to_variant();
            dbus_call(
                &c,
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                Some(&args),
            )
        })
        .and_then(|r| r.child_value(0).get::<bool>())
        .unwrap_or(false);

    if nm_running {
        match connect_wifi_dbus_nm(ssid, password) {
            Ok(()) => return Ok(()),
            Err(nm_err) => {
                if !nm_err.contains("Authentication failed") {
                    let mut args = vec!["device", "wifi", "connect", ssid];
                    if let Some(pw) = password.filter(|p| !p.is_empty()) {
                        args.push("password");
                        args.push(pw);
                    }
                    if let Ok(out) = Command::new("nmcli").args(&args).output() {
                        if out.status.success() {
                            return Ok(());
                        }
                    }
                }
                return Err(nm_err);
            }
        }
    }

    if connect_wifi_dbus_iwd(ssid) {
        return Ok(());
    }
    Err(
        "No supported Wi-Fi manager (NetworkManager or iwd) could connect to this network."
            .to_string(),
    )
}

fn switch_keyboard_x11_xkb(index: usize) -> bool {
    let Ok((conn, _)) = x11rb::connect(None) else {
        return false;
    };
    let Some(ext) = conn.xkb_use_extension(1, 0).ok().and_then(|c| c.reply().ok()) else {
        return false;
    };
    if !ext.supported {
        return false;
    }
    let grp = match index {
        0 => xkb::Group::M1,
        1 => xkb::Group::M2,
        2 => xkb::Group::M3,
        _ => xkb::Group::M4,
    };
    conn.xkb_latch_lock_state(
        xkb::ID::USE_CORE_KBD.into(),
        ModMask::from(0u8),
        ModMask::from(0u8),
        true,
        grp,
        ModMask::from(0u8),
        false,
        0,
    )
    .ok()
    .and_then(|v| v.check().ok())
    .is_some()
}

pub fn switch_keyboard_layout(layout_code: &str, index: usize) -> bool {
    let clean = layout_code.trim();
    if clean.is_empty() {
        return false;
    }
    if let Some(sess) = dbus_session() {
        let args = (index as u32,).to_variant();
        if let Some(reply) = dbus_call(
            &sess,
            "org.kde.keyboard",
            "/Layouts",
            "org.kde.KeyboardLayouts",
            "setLayout",
            Some(&args),
        ) {
            if reply.child_value(0).get::<bool>().unwrap_or(true) {
                return true;
            }
        }
    }
    if Command::new("qdbus")
        .args([
            "org.kde.keyboard",
            "/Layouts",
            "setLayout",
            &index.to_string(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return true;
    }
    if Command::new("gsettings")
        .args([
            "set",
            "org.gnome.desktop.input-sources",
            "current",
            &index.to_string(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return true;
    }
    if Command::new("hyprctl")
        .args(["switchxkblayout", "all", &index.to_string()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return true;
    }
    if Command::new("swaymsg")
        .args([
            "input",
            "type:keyboard",
            "xkb_switch_layout",
            &index.to_string(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return true;
    }
    if switch_keyboard_x11_xkb(index) {
        return true;
    }
    Command::new("setxkbmap")
        .arg(clean)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[derive(Debug, Clone, Default)]
pub struct PlatformSnapshot {
    pub audio: AudioState,
    pub battery: BatteryState,
    pub keyboard: KeyboardLayoutState,
    pub network: NetworkState,
}

pub struct PlatformMonitor {
    state: Arc<Mutex<PlatformSnapshot>>,
    running: Arc<std::sync::atomic::AtomicBool>,
}

impl PlatformMonitor {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(PlatformSnapshot::default()));
        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let st_c = Arc::clone(&state);
        let run_c = Arc::clone(&running);
        std::thread::spawn(move || {
            let mut tick: u64 = 0;
            while run_c.load(std::sync::atomic::Ordering::Relaxed) {
                if tick.is_multiple_of(3) {
                    let a = audio::query_audio();
                    if let Ok(mut g) = st_c.lock() {
                        g.audio = a;
                    }
                }
                if tick.is_multiple_of(5) {
                    let n = query_network();
                    if let Ok(mut g) = st_c.lock() {
                        g.network = n;
                    }
                }
                if tick.is_multiple_of(10) {
                    let b = query_battery();
                    if let Ok(mut g) = st_c.lock() {
                        g.battery = b;
                    }
                }
                if tick.is_multiple_of(15) {
                    let k = query_keyboard_layout();
                    if let Ok(mut g) = st_c.lock() {
                        g.keyboard = k;
                    }
                }
                tick = tick.wrapping_add(1);
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        });

        Self { state, running }
    }

    pub fn snapshot(&self) -> PlatformSnapshot {
        self.state.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn refresh_network_now(&self) -> PlatformSnapshot {
        let n = query_network();
        if let Ok(mut g) = self.state.lock() {
            g.network = n;
            return g.clone();
        }
        PlatformSnapshot::default()
    }

    pub fn update_audio_cached(&self, muted: Option<bool>, volume: Option<i32>) {
        if let Ok(mut g) = self.state.lock() {
            if let Some(m) = muted {
                g.audio.muted = m;
            }
            if let Some(v) = volume {
                g.audio.volume_percent = v.clamp(0, 100);
            }
        }
    }

    pub fn update_keyboard_cached(&self, short: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.keyboard.current_short_name = short.to_string();
            g.keyboard.current_long_name = short.to_ascii_uppercase();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraPortalOutcome {
    Granted,
    Cancelled,
    Denied,
    NoCamera,
    Unavailable,
}

pub fn request_camera_portal_permission() -> CameraPortalOutcome {
    let Some(conn) = dbus_session() else {
        return CameraPortalOutcome::Unavailable;
    };

    if let Some(val) = dbus_get_prop(
        &conn,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Camera",
        "IsCameraPresent",
    ) {
        if val.get::<bool>() == Some(false) {
            return CameraPortalOutcome::NoCamera;
        }
    }

    let Some(unique) = conn.unique_name() else {
        return CameraPortalOutcome::Unavailable;
    };
    let sender_segment = unique.as_str().trim_start_matches(':').replace('.', "_");
    let token = format!("seb_cam_{}", std::process::id());
    let expected_path = format!("/org/freedesktop/portal/desktop/request/{sender_segment}/{token}");

    let ctx = glib::MainContext::new();
    let result_code = Arc::new(Mutex::new(None::<u32>));
    let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let res_sig = Arc::clone(&result_code);
    let ctx_sig = ctx.clone();

    let outcome = ctx.with_thread_default(|| {
        let sub_id = conn.signal_subscribe(
            Some("org.freedesktop.portal.Desktop"),
            Some("org.freedesktop.portal.Request"),
            Some("Response"),
            Some(&expected_path),
            None,
            gio::DBusSignalFlags::NONE,
            move |_conn, _sender, _obj_path, _iface, _signal, params| {
                let code = params.child_value(0).get::<u32>().unwrap_or(2);
                if let Ok(mut g) = res_sig.lock() {
                    *g = Some(code);
                }
                ctx_sig.wakeup();
            },
        );

        let opts = VariantDict::new(None);
        opts.insert("handle_token", &token.as_str());
        let args = Variant::tuple_from_iter([opts.end()]);

        if dbus_call(
            &conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Camera",
            "AccessCamera",
            Some(&args),
        )
        .is_none()
        {
            conn.signal_unsubscribe(sub_id);
            return CameraPortalOutcome::Unavailable;
        }

        let to_flag = Arc::clone(&timed_out);
        let ctx_to = ctx.clone();
        let timeout_src = glib::timeout_source_new(std::time::Duration::from_secs(60), None, glib::Priority::DEFAULT, move || {
            to_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            ctx_to.wakeup();
            glib::ControlFlow::Break
        });
        timeout_src.attach(Some(&ctx));

        loop {
            if let Ok(g) = result_code.lock() {
                if let Some(code) = *g {
                    timeout_src.destroy();
                    conn.signal_unsubscribe(sub_id);
                    return match code {
                        0 => CameraPortalOutcome::Granted,
                        1 => CameraPortalOutcome::Cancelled,
                        _ => CameraPortalOutcome::Denied,
                    };
                }
            }
            if timed_out.load(std::sync::atomic::Ordering::SeqCst) {
                timeout_src.destroy();
                conn.signal_unsubscribe(sub_id);
                return CameraPortalOutcome::Unavailable;
            }
            ctx.iteration(true);
        }
    });

    outcome.unwrap_or(CameraPortalOutcome::Unavailable)
}

impl Drop for PlatformMonitor {
    fn drop(&mut self) {
        self.running
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wpctl_and_nmcli_and_localectl() {
        let audio = parse_wpctl_volume("Volume: 0.65 [MUTED]");
        assert!(audio.available && audio.muted && audio.volume_percent == 65);

        let kb = parse_localectl("   X11 Layout: us,id\n   X11 Variant: intl\n");
        assert_eq!(kb.current_short_name, "US");
        assert_eq!(kb.current_long_name, "intl");

        let net = parse_nmcli_network(
            "wlan0:wifi:connected:Campus\\:WiFi\n",
            "yes:Campus\\:WiFi:82\n",
        );
        assert!(net.available);
        assert_eq!(net.active_connection, "Campus:WiFi");
        assert_eq!(net.networks.len(), 1);
        assert_eq!(net.networks[0].signal_percent, 82);
    }

    #[test]
    fn dbus_nested_dict_lookup_and_nm_settings_construction() {
        let conn_sec = VariantDict::new(None);
        conn_sec.insert("type", &"802-11-wireless");
        conn_sec.insert("id", &"CampusWiFi");

        let wifi_sec = VariantDict::new(None);
        let ssid_var = Variant::array_from_fixed_array(b"CampusWiFi");
        wifi_sec.insert_value("ssid", &ssid_var);

        let entry_ty = VariantTy::new("{sa{sv}}").unwrap();
        let sections = vec![
            make_section_entry("connection", conn_sec.end()),
            make_section_entry("802-11-wireless", wifi_sec.end()),
        ];
        let settings = Variant::array_from_iter_with_type(entry_ty, sections);
        assert_eq!(settings.type_().as_str(), "a{sa{sv}}");

        assert!(nested_dict_contains(&settings, "connection"));
        assert!(!nested_dict_contains(&settings, "missing"));

        let wdict = lookup_nested_dict(&settings, "802-11-wireless").expect("wifi section");
        let raw_ssid = wdict
            .lookup_value("ssid", None)
            .map(|v| variant_to_bytes(&v))
            .unwrap();
        assert_eq!(raw_ssid, b"CampusWiFi");
    }
}
