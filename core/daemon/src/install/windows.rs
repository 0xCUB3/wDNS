//! Windows: a service that starts with the computer, and every connected
//! network adapter's DNS pointed at it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const NAME: &str = "wdnsd";

fn powershell(script: &str) -> Result<String, String> {
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| format!("powershell: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn installed_exe() -> PathBuf {
    let base = std::env::var_os("ProgramFiles").map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
    base.join("wDNS").join("wdnsd.exe")
}

const UP_ADAPTERS: &str = "Get-NetAdapter | Where-Object Status -eq 'Up'";

pub fn install(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e} (run as an administrator)", dir.display()))?;
    let exe = installed_exe();
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    if current != exe {
        std::fs::create_dir_all(exe.parent().unwrap()).map_err(|e| e.to_string())?;
        std::fs::copy(&current, &exe).map_err(|e| format!("{}: {e} (run as an administrator)", exe.display()))?;
    }
    // The servers in use now: the fallback, and the "System" choice.
    let listed = powershell(&format!(
        "{UP_ADAPTERS} | ForEach-Object {{ (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex).ServerAddresses }}"
    ))
    .unwrap_or_default();
    let servers: Vec<String> = listed
        .lines()
        .filter_map(|l| l.trim().parse::<std::net::IpAddr>().ok())
        .filter(|ip| !ip.is_loopback())
        .map(|ip| ip.to_string())
        .collect();
    if !servers.is_empty() {
        wdns_daemon::paths::write_json(&wdns_daemon::paths::system_file(dir), &servers).map_err(|e| e.to_string())?;
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("{e} (run as an administrator)"))?;
    let service = match manager.open_service(NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS) {
        Ok(s) => s,
        Err(_) => manager
            .create_service(
                &ServiceInfo {
                    name: OsString::from(NAME),
                    display_name: OsString::from("wDNS"),
                    service_type: ServiceType::OWN_PROCESS,
                    start_type: ServiceStartType::AutoStart,
                    error_control: ServiceErrorControl::Normal,
                    executable_path: exe.clone(),
                    launch_arguments: vec![OsString::from("service")],
                    dependencies: vec![],
                    account_name: None,
                    account_password: None,
                },
                ServiceAccess::START | ServiceAccess::QUERY_STATUS,
            )
            .map_err(|e| e.to_string())?,
    };
    if !matches!(service.query_status().map(|s| s.current_state), Ok(ServiceState::Running)) {
        service.start::<&str>(&[]).map_err(|e| e.to_string())?;
    }
    wait_until_answering()?;
    powershell(&format!(
        "{UP_ADAPTERS} | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('127.0.0.1','::1') }}"
    ))?;
    println!("wDNS is running and this computer's DNS goes through it. Run wdnsd status to check.");
    Ok(())
}

pub fn uninstall(dir: &Path) -> Result<(), String> {
    // Adapters pointed at wDNS go back to the network's DNS (DHCP).
    powershell(
        "Get-NetAdapter | ForEach-Object { $i = $_.ifIndex; if ((Get-DnsClientServerAddress -InterfaceIndex $i).ServerAddresses -contains '127.0.0.1') { Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses } }",
    )?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(|e| e.to_string())?;
    if let Ok(service) = manager.open_service(NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS) {
        let _ = service.stop();
        service.delete().map_err(|e| e.to_string())?;
    }
    println!("wDNS is stopped and DNS is back to the network's. Your settings stay in {}.", dir.display());
    Ok(())
}

define_windows_service!(ffi_service_main, service_entry);

pub fn service_main() -> Result<(), String> {
    service_dispatcher::start(NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn wait_until_answering() -> Result<(), String> {
    let query = wdns_core::dns::query(0x5753, wdns_core::filter::SELF_TEST_NAME, wdns_core::dns::TYPE_A);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    socket.set_read_timeout(Some(Duration::from_millis(500))).ok();
    let mut buf = [0u8; 512];
    for _ in 0..20 {
        let _ = socket.send_to(&query, ("127.0.0.1", 53));
        if socket.recv_from(&mut buf).is_ok() {
            return Ok(());
        }
    }
    Err("wdnsd did not answer on 127.0.0.1:53 (port 53 may be in use by another app or ICS). DNS was not changed.".into())
}

fn service_entry(_: Vec<OsString>) {
    let service = match wdns_daemon::Service::open(&wdns_daemon::paths::dir()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("wdnsd: open failed: {e}");
            return;
        }
    };
    let stopping = service.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stopping.stop();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(NAME, handler) else { return };
    let report = |state, accept, code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        });
    };
    report(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0);
    service.run_background();
    let exit_code = match wdns_daemon::server::serve(service, &wdns_daemon::server::default_addresses()) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("wdnsd: serve failed: {e}");
            1
        }
    };
    report(ServiceState::Stopped, ServiceControlAccept::empty(), exit_code);
}
