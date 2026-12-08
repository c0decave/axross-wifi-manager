//! What sysfs says about a radio's device: bus, driver, ids, the strings a
//! USB device reports. Read-only, from `/sys/class/ieee80211/<phy>/device`
//! (a different root for the tests).

use std::fs;
use std::path::{Path, PathBuf};

use axross_wifi_core::caps::DeviceInfo;

fn read_trim(p: &Path) -> Option<String> {
    let s = fs::read_to_string(p).ok()?;
    let s = s.trim();
    if s.is_empty() || s.len() > 256 {
        return None;
    }
    // device-provided strings: printable only
    Some(s.chars().filter(|c| !c.is_control()).collect())
}

fn link_name(p: &Path) -> Option<String> {
    fs::read_link(p)
        .ok()?
        .file_name()?
        .to_str()
        .map(str::to_string)
}

fn hex_id(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim_start_matches("0x").to_ascii_lowercase())
}

/// The device facts of a radio. `root` is `/sys` normally.
pub fn device_info(root: &Path, phy: &str) -> DeviceInfo {
    let mut d = DeviceInfo::default();
    if phy.contains('/') || phy.contains("..") {
        return d;
    }
    let dev: PathBuf = root.join("class/ieee80211").join(phy).join("device");
    let Ok(real) = fs::canonicalize(&dev) else {
        return d;
    };
    d.sysfs_path = Some(real.display().to_string());
    d.driver = link_name(&dev.join("driver"));
    d.bus = link_name(&dev.join("subsystem"));
    if d.bus.is_none() && real.components().any(|c| c.as_os_str() == "virtual") {
        d.bus = Some("virtual".into());
    }
    match d.bus.as_deref() {
        Some("pci") => {
            d.vendor_id = hex_id(read_trim(&dev.join("vendor")));
            d.product_id = hex_id(read_trim(&dev.join("device")));
            d.subsystem_vendor_id = hex_id(read_trim(&dev.join("subsystem_vendor")));
            d.subsystem_device_id = hex_id(read_trim(&dev.join("subsystem_device")));
        }
        Some("usb") => {
            // the radio hangs off a USB interface; the ids are on its device
            let usbdev = if dev.join("idVendor").exists() {
                dev.clone()
            } else {
                dev.join("..")
            };
            d.vendor_id = hex_id(read_trim(&usbdev.join("idVendor")));
            d.product_id = hex_id(read_trim(&usbdev.join("idProduct")));
            d.manufacturer = read_trim(&usbdev.join("manufacturer"));
            d.product = read_trim(&usbdev.join("product"));
        }
        Some("sdio") => {
            d.vendor_id = hex_id(read_trim(&dev.join("vendor")));
            d.product_id = hex_id(read_trim(&dev.join("device")));
        }
        _ => {}
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("axw-sysfs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn usb_stick() {
        let root = tmp("usb");
        let usb = root.join("devices/pci0000:00/0000:00:14.0/usb1/1-2");
        let intf = usb.join("1-2:1.0");
        fs::create_dir_all(&intf).unwrap();
        fs::create_dir_all(root.join("bus/usb/drivers/mt7921u")).unwrap();
        fs::create_dir_all(root.join("bus/usb")).unwrap();
        fs::write(usb.join("idVendor"), "0e8d\n").unwrap();
        fs::write(usb.join("idProduct"), "7961\n").unwrap();
        fs::write(usb.join("product"), "Wireless\u{7}_Device\n").unwrap();
        symlink(root.join("bus/usb/drivers/mt7921u"), intf.join("driver")).unwrap();
        symlink(root.join("bus/usb"), intf.join("subsystem")).unwrap();
        let cls = root.join("class/ieee80211/phy1");
        fs::create_dir_all(&cls).unwrap();
        symlink(&intf, cls.join("device")).unwrap();
        let d = device_info(&root, "phy1");
        assert_eq!(d.bus.as_deref(), Some("usb"));
        assert_eq!(d.driver.as_deref(), Some("mt7921u"));
        assert_eq!(d.vendor_id.as_deref(), Some("0e8d"));
        assert_eq!(d.product_id.as_deref(), Some("7961"));
        assert_eq!(
            d.product.as_deref(),
            Some("Wireless_Device"),
            "control characters dropped"
        );
        assert_eq!(device_info(&root, "../phy1"), DeviceInfo::default());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pci_card_and_missing() {
        let root = tmp("pci");
        let dev = root.join("devices/pci0000:00/0000:00:1c.0/0000:02:00.0");
        fs::create_dir_all(&dev).unwrap();
        fs::create_dir_all(root.join("bus/pci/drivers/iwlwifi")).unwrap();
        fs::write(dev.join("vendor"), "0x8086\n").unwrap();
        fs::write(dev.join("device"), "0x2725\n").unwrap();
        symlink(root.join("bus/pci/drivers/iwlwifi"), dev.join("driver")).unwrap();
        symlink(root.join("bus/pci"), dev.join("subsystem")).unwrap();
        let cls = root.join("class/ieee80211/phy0");
        fs::create_dir_all(&cls).unwrap();
        symlink(&dev, cls.join("device")).unwrap();
        let d = device_info(&root, "phy0");
        assert_eq!(d.bus.as_deref(), Some("pci"));
        assert_eq!(d.vendor_id.as_deref(), Some("8086"));
        assert_eq!(d.product_id.as_deref(), Some("2725"));
        assert_eq!(device_info(&root, "phy9"), DeviceInfo::default());
        let _ = fs::remove_dir_all(&root);
    }
}
