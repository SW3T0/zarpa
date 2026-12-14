// SPDX-License-Identifier: Apache-2.0
//! Text shown to people. `--json` output is the API types serialized as they are.

use zarpa_core::api::{DeviceList, SecretStoreKind, SelfInfo};

/// `zarpa status` for people.
pub fn status(info: &SelfInfo) -> String {
    let store = match info.secret_store {
        SecretStoreKind::OsKeyring => "OS keyring",
        SecretStoreKind::File => "key file in the state folder",
    };
    let paired = match info.paired_devices {
        1 => "1 device".to_string(),
        n => format!("{n} devices"),
    };
    format!(
        "This device  {} ({})\n\
         Device ID    {}\n\
         Key stored   {store}\n\
         Paired with  {paired}\n\
         Daemon       zarpad {}, running\n\
         Network      {}\n",
        info.name,
        info.id.short(),
        info.id,
        info.version,
        network(info),
    )
}

fn network(info: &SelfInfo) -> String {
    if info.listening.is_empty() {
        return "not started".to_string();
    }
    let ports: Vec<String> = info
        .listening
        .iter()
        .map(|a| format!("udp {}", a.port()))
        .collect();
    let discovery = if info.discovery {
        "discovery on"
    } else {
        "discovery off"
    };
    format!("{}, {discovery}", ports.join(", "))
}

/// `zarpa devices` for people.
pub fn devices(list: &DeviceList) -> String {
    if list.devices.is_empty() {
        return "No paired devices yet.\n".to_string();
    }
    let width = list
        .devices
        .iter()
        .map(|d| d.name.chars().count())
        .max()
        .unwrap_or(0)
        .max(4);
    let mut out = format!(
        "{:<width$}  {:<8}  {:<7}  {:<10}  ADDRESS\n",
        "NAME", "ID", "STATUS", "PAIRED"
    );
    for d in &list.devices {
        let status = if d.online { "online" } else { "offline" };
        let addr = d
            .addrs
            .first()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "-".into());
        let line = format!(
            "{:<width$}  {:<8}  {status:<7}  {:<10}  {addr}",
            d.name,
            d.id.short(),
            date(d.paired_at)
        );
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// A Unix time as `YYYY-MM-DD` (UTC), without a date library.
fn date(unix_seconds: u64) -> String {
    // Howard Hinnant's days-to-civil algorithm.
    let z = (unix_seconds / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use zarpa_core::api::DeviceInfo;
    use zarpa_core::DeviceId;

    #[test]
    fn dates_are_civil_utc() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(1_798_000_000), "2026-12-23");
    }

    #[test]
    fn devices_table_and_empty_list() {
        assert_eq!(
            devices(&DeviceList { devices: vec![] }),
            "No paired devices yet.\n"
        );
        let list = DeviceList {
            devices: vec![
                DeviceInfo {
                    id: DeviceId::from_bytes([0xab; 32]),
                    name: "Laptop".into(),
                    paired_at: 0,
                    online: true,
                    addrs: vec![
                        "192.168.0.23:4000".parse().unwrap(),
                        "10.0.0.2:4000".parse().unwrap(),
                    ],
                    last_seen: Some(1),
                },
                DeviceInfo {
                    id: DeviceId::from_bytes([0xcd; 32]),
                    name: "Phone".into(),
                    paired_at: 0,
                    online: false,
                    addrs: vec![],
                    last_seen: None,
                },
            ],
        };
        assert_eq!(
            devices(&list),
            "NAME    ID        STATUS   PAIRED      ADDRESS\n\
             Laptop  abababab  online   1970-01-01  192.168.0.23:4000\n\
             Phone   cdcdcdcd  offline  1970-01-01  -\n"
        );
    }

    #[test]
    fn status_shows_the_network() {
        let mut info = SelfInfo {
            id: DeviceId::from_bytes([1; 32]),
            name: "pc".into(),
            secret_store: SecretStoreKind::File,
            version: "0.1.0".into(),
            paired_devices: 0,
            listening: vec![],
            discovery: false,
        };
        assert!(status(&info).contains("Network      not started\n"));
        info.listening = vec!["0.0.0.0:4000".parse().unwrap()];
        info.discovery = true;
        assert!(status(&info).contains("Network      udp 4000, discovery on\n"));
    }
}
