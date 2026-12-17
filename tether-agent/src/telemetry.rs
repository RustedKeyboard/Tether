use tether_common::SystemTelemetry;
use std::collections::BTreeSet;
use std::net::IpAddr;
use sysinfo::{Disks, Networks, System};

pub struct TelemetryCollector {
    sys: System,
    disks: Disks,
    networks: Networks,
    os_version: String,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let disks = Disks::new_with_refreshed_list();
        let networks = Networks::new_with_refreshed_list();
        let os_version = System::long_os_version()
            .or_else(System::name)
            .unwrap_or_else(|| std::env::consts::OS.to_string());
        Self {
            sys,
            disks,
            networks,
            os_version,
        }
    }

    pub fn sample(&mut self) -> SystemTelemetry {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.disks.refresh(true);
        self.networks.refresh(true);

        let cpu_percent = self.sys.global_cpu_usage().clamp(0.0, 100.0);
        let mem_total_bytes = self.sys.total_memory();
        let mem_used_bytes = self.sys.used_memory().min(mem_total_bytes);

        // Deduplicate disk mount points / devices when summing total & used bytes.
        let mut seen_mounts = BTreeSet::new();
        let mut disk_total_bytes: u64 = 0;
        let mut disk_used_bytes: u64 = 0;
        for d in self.disks.list() {
            let total = d.total_space();
            if total == 0 {
                continue;
            }
            let mount_key = d.mount_point().to_string_lossy().into_owned();
            if !seen_mounts.insert(mount_key) {
                continue;
            }
            let avail = d.available_space().min(total);
            disk_total_bytes = disk_total_bytes.saturating_add(total);
            disk_used_bytes = disk_used_bytes.saturating_add(total.saturating_sub(avail));
        }

        let mut ips = BTreeSet::new();
        for (_iface, data) in self.networks.iter() {
            for ipnet in data.ip_networks() {
                if let IpAddr::V4(v4) = ipnet.addr {
                    if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() {
                        ips.insert(v4.to_string());
                    }
                }
            }
        }

        SystemTelemetry {
            cpu_percent: (cpu_percent * 10.0).round() / 10.0,
            mem_used_bytes,
            mem_total_bytes,
            disk_used_bytes,
            disk_total_bytes,
            system_uptime_secs: System::uptime(),
            local_ips: ips.into_iter().take(6).collect(),
            os_version: self.os_version.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_valid_host_telemetry() {
        let mut collector = TelemetryCollector::new();
        let t = collector.sample();
        assert!(t.mem_total_bytes > 0, "Expected non-zero total RAM");
        assert!(t.mem_used_bytes <= t.mem_total_bytes);
        assert!((0.0..=100.0).contains(&t.cpu_percent));
        assert!(!t.os_version.is_empty());
    }
}
