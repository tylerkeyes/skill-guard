use anyhow::Result;
<<<<<<< Updated upstream
use skill_guard_types::SocketInfo;
||||||| Stash base
use libproc::file_info::{pidfdinfo, ListFDs, ProcFDType};
use libproc::net_info::{SocketFDInfo, SocketInfoKind, TcpSIState};
use libproc::proc_pid::listpidinfo;
use libproc::proc_pid::pidinfo;
use libproc::task_info::TaskAllInfo;
use skill_guard_types::{SocketFamily, SocketInfo, SocketState};
=======
use libproc::file_info::{ListFDs, ProcFDType, pidfdinfo};
use libproc::net_info::{SocketFDInfo, SocketInfoKind, TcpSIState};
use libproc::proc_pid::listpidinfo;
use libproc::proc_pid::pidinfo;
use libproc::task_info::TaskAllInfo;
use skill_guard_types::{SocketFamily, SocketInfo, SocketState};
>>>>>>> Stashed changes
use std::collections::HashSet;

/// Enumerates open sockets for a given PID using libproc.
pub struct SocketPoller;

impl SocketPoller {
    /// Get all TCP socket info for a given PID.
    pub fn poll_pid(pid: i32) -> Result<HashSet<SocketInfo>> {
        #[cfg(not(target_os = "macos"))]
        {
            let _ = pid;
            return Err(anyhow::anyhow!(
                "socket polling via libproc is only supported on macOS"
            ));
        }

        #[cfg(target_os = "macos")]
        {
        use libproc::file_info::{pidfdinfo, ListFDs, ProcFDType};
        use libproc::net_info::{SocketFDInfo, SocketInfoKind, TcpSIState};
        use libproc::proc_pid::listpidinfo;
        use libproc::proc_pid::pidinfo;
        use libproc::task_info::TaskAllInfo;
        use skill_guard_types::{SocketFamily, SocketState};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        use tracing::{debug, trace};

        let mut sockets = HashSet::new();

        let task_info = pidinfo::<TaskAllInfo>(pid, 0)
            .map_err(|e| anyhow::anyhow!("pidinfo for {pid}: {e}"))?;

        let fds = listpidinfo::<ListFDs>(pid, task_info.pbsd.pbi_nfiles as usize)
            .map_err(|e| anyhow::anyhow!("listpidinfo for {pid}: {e}"))?;

        for fd in &fds {
            let fd_type = ProcFDType::from(fd.proc_fdtype);
            if !matches!(fd_type, ProcFDType::Socket) {
                continue;
            }

            let socket_info = match pidfdinfo::<SocketFDInfo>(pid, fd.proc_fd) {
                Ok(info) => info,
                Err(e) => {
                    trace!(pid, fd = fd.proc_fd, error = %e, "failed to get socket fd info");
                    continue;
                }
            };

            let si = &socket_info.psi;
            let kind = SocketInfoKind::from(si.soi_kind);

            // We only care about TCP sockets (IPv4/IPv6)
            if !matches!(kind, SocketInfoKind::Tcp) {
                continue;
            }

            // Safety: soi_kind == Tcp so soi_proto.pri_tcp is valid
            let tcp_info = unsafe { si.soi_proto.pri_tcp };
            let in_info = &tcp_info.tcpsi_ini;

            let state = match TcpSIState::from(tcp_info.tcpsi_state) {
                TcpSIState::Established => SocketState::Established,
                TcpSIState::Listen => SocketState::Listen,
                TcpSIState::SynSent => SocketState::SynSent,
                TcpSIState::SynReceived => SocketState::SynReceived,
                TcpSIState::CloseWait => SocketState::CloseWait,
                TcpSIState::TimeWait => SocketState::TimeWait,
                _ => SocketState::Other,
            };

            // Determine address family from insi_vflag
            let (family, local_addr, remote_addr) = if in_info.insi_vflag == 4 {
                // IPv4: extract from in_addr (network byte order u32)
                let local_ip = unsafe {
                    let addr = in_info.insi_laddr.ina_46.i46a_addr4.s_addr;
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(addr)))
                };
                let remote_ip = unsafe {
                    let addr = in_info.insi_faddr.ina_46.i46a_addr4.s_addr;
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(addr)))
                };
                (
                    SocketFamily::IPv4,
                    SocketAddr::new(local_ip, u16::from_be(in_info.insi_lport as u16)),
                    SocketAddr::new(remote_ip, u16::from_be(in_info.insi_fport as u16)),
                )
            } else if in_info.insi_vflag == 6 {
                // IPv6
                let local_ip = unsafe {
                    let raw = in_info.insi_laddr.ina_6;
                    IpAddr::V6(Ipv6Addr::from(raw.s6_addr))
                };
                let remote_ip = unsafe {
                    let raw = in_info.insi_faddr.ina_6;
                    IpAddr::V6(Ipv6Addr::from(raw.s6_addr))
                };
                (
                    SocketFamily::IPv6,
                    SocketAddr::new(local_ip, u16::from_be(in_info.insi_lport as u16)),
                    SocketAddr::new(remote_ip, u16::from_be(in_info.insi_fport as u16)),
                )
            } else {
                trace!(pid, vflag = in_info.insi_vflag, "unknown address family");
                continue;
            };

            sockets.insert(SocketInfo {
                family,
                local_addr,
                remote_addr,
                state,
            });
        }

        debug!(pid, count = sockets.len(), "polled sockets");
        Ok(sockets)
        } // end #[cfg(target_os = "macos")]
    }
}
