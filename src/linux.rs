#![cfg(target_os = "linux")]

use futures::stream::TryStreamExt;
use std::fs;
use std::fs::Permissions;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::str::FromStr;

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::BufRead;
use std::path::{Path, PathBuf};

use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::route::RouteMessage;
use rtnetlink::{Handle, LinkMessageBuilder, LinkUnspec, RouteMessageBuilder, RuleMessageBuilder, new_connection};

use cidr::IpCidr;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

use crate::{ETC_RESOLV_CONF_FILE, TproxyArgs, TproxyStateInner, run_command};

static IPV6_DEFAULT_ROUTE: std::sync::LazyLock<IpCidr> = std::sync::LazyLock::new(|| IpCidr::from_str("::/0").unwrap());
static IPV6_SPACE_LOWER: std::sync::LazyLock<IpCidr> = std::sync::LazyLock::new(|| IpCidr::from_str("::/1").unwrap());
static IPV6_SPACE_UPPER: std::sync::LazyLock<IpCidr> = std::sync::LazyLock::new(|| IpCidr::from_str("8000::/1").unwrap());

static IPV4_DEFAULT_ROUTE: std::sync::LazyLock<IpCidr> = std::sync::LazyLock::new(|| IpCidr::from_str("0.0.0.0/0").unwrap());
static IPV4_SPACE_LOWER: std::sync::LazyLock<IpCidr> = std::sync::LazyLock::new(|| IpCidr::from_str("0.0.0.0/1").unwrap());
static IPV4_SPACE_UPPER: std::sync::LazyLock<IpCidr> = std::sync::LazyLock::new(|| IpCidr::from_str("128.0.0.0/1").unwrap());

static ROUTING_TABLE_MAIN: u32 = 254;

fn bytes_to_string(bytes: Vec<u8>) -> Result<String> {
    match String::from_utf8(bytes) {
        Ok(content) => Ok(content),
        Err(e) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("error converting bytes to string: {e}")).into()),
    }
}

async fn netlink_do<F, T, R>(f: F) -> Result<R>
where
    F: Fn(Handle) -> T,
    T: Future<Output = Result<R>>,
{
    let action = async || {
        let (connection, handle, _) = new_connection()?;
        tokio::spawn(connection);
        f(handle).await
    };
    action().await
}

async fn ip_route_add_msg(msg: &RouteMessage) -> Result<()> {
    netlink_do(async |handle| Ok(handle.route().add(msg.clone()).execute().await?)).await
}

async fn ip_link_get_index(dev: &str) -> Result<u32> {
    netlink_do(async |handle| {
        let mut interfaces = handle.link().get().match_name(String::from(dev)).execute();
        match interfaces.try_next().await? {
            Some(link) => Ok(link.header.index),
            None => Err(std::io::Error::new(std::io::ErrorKind::NotFound, "Interface not found").into()),
        }
    })
    .await
}

async fn ip_route_add(dest: &IpCidr, dev: &str, table: u32) -> Result<RouteMessage> {
    let index = ip_link_get_index(dev).await?;
    netlink_do(async |handle| {
        let route = RouteMessageBuilder::<IpAddr>::new_static()
            .destination_prefix(dest.first_address(), dest.network_length())
            .table_id(table)
            .output_interface(index)
            .build();
        handle.route().add(route.clone()).execute().await?;
        Ok(route)
    })
    .await
}

async fn ip_route_flush(table: u32, ip_family: AddressFamily) -> Result<()> {
    netlink_do(async |handle| {
        let mut routes = handle.route().dump().match_family(ip_family).match_table(table).execute();

        while let Some(route) = routes.try_next().await? {
            let msg = route.clone();
            handle.route().del(msg).execute().await?
        }

        Ok(())
    })
    .await
}

async fn ip_route_del_msg(msg: &RouteMessage) -> Result<()> {
    netlink_do(async |handle| Ok(handle.route().del(msg.clone()).execute().await?)).await
}

async fn ip_link_set_up(dev: &str) -> Result<()> {
    netlink_do(async |handle| {
        let msg = LinkMessageBuilder::<LinkUnspec>::default().name(String::from(dev)).up().build();
        Ok(handle.link().set(msg).execute().await?)
    })
    .await
}

async fn ip_link_del(dev: &str) -> Result<()> {
    let index = ip_link_get_index(dev).await?;
    netlink_do(async |handle| Ok(handle.link().del_ifindex(index).execute().await?)).await
}

fn route_priority(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            rtnetlink::packet_route::route::RouteAttribute::Priority(priority) => Some(*priority),
            _ => None,
        })
        .unwrap_or_default()
}

fn compare_routes(entry1: &RouteMessage, entry2: &RouteMessage) -> std::cmp::Ordering {
    entry2
        .header
        .destination_prefix_length
        .cmp(&entry1.header.destination_prefix_length)
        .then_with(|| route_priority(entry1).cmp(&route_priority(entry2)))
}

async fn ip_route_show(ip_family: AddressFamily, table: u32) -> Result<Vec<RouteMessage>> {
    netlink_do(async |handle| {
        let mut routes = handle.route().dump().match_family(ip_family).match_table(table).execute();
        let mut route_messages = Vec::new();
        while let Some(route) = routes.try_next().await? {
            route_messages.push(route);
        }

        route_messages.sort_by(compare_routes);

        Ok(route_messages)
    })
    .await
}

fn find_free_rule_priority(used_priorities: &HashSet<u32>) -> Option<u32> {
    (32760_u32..=32765).find(|priority| !used_priorities.contains(priority))
}

async fn ip_rule_add(ip_family: AddressFamily, fwmark: u32, table: u32) -> Result<rtnetlink::packet_route::rule::RuleMessage> {
    netlink_do(async |handle| {
        for _ in 0..16 {
            let mut used_priorities = HashSet::new();
            let mut rules = handle.rule().dump().match_family(ip_family).execute();
            while let Some(rule) = rules.try_next().await? {
                if let Some(priority) = rule.attributes.iter().find_map(|attribute| {
                    if let rtnetlink::packet_route::rule::RuleAttribute::Priority(value) = attribute {
                        Some(*value)
                    } else {
                        None
                    }
                }) {
                    used_priorities.insert(priority);
                }
            }
            let priority =
                find_free_rule_priority(&used_priorities).ok_or_else(|| std::io::Error::other("no free routing rule priority"))?;
            let rule = if ip_family == AddressFamily::Inet6 {
                RuleMessageBuilder::<Ipv6Addr>::new()
                    .priority(priority)
                    .fw_mark(fwmark)
                    .table_id(table)
                    .build()
            } else {
                RuleMessageBuilder::<Ipv4Addr>::new()
                    .priority(priority)
                    .fw_mark(fwmark)
                    .table_id(table)
                    .build()
            };
            match handle.rule().add(rule.clone()).execute().await {
                Ok(()) => return Ok(rule),
                Err(error) if is_route_already_exists(&error) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(std::io::Error::other("routing rule priority remained occupied after retries").into())
    })
    .await
}

async fn ip_rule_del(target: &rtnetlink::packet_route::rule::RuleMessage) -> Result<()> {
    netlink_do(async |handle| match handle.rule().del(target.clone()).execute().await {
        Ok(()) => Ok(()),
        Err(rtnetlink::Error::NetlinkError(error)) if error.code == -(nix::errno::Errno::ENOENT as i32) => Ok(()),
        Err(error) => Err(error.into()),
    })
    .await
}

fn route_msg_to_cidr(msg: &rtnetlink::packet_route::route::RouteMessage) -> Result<IpCidr> {
    let mut net_addr: Option<IpAddr> = match msg.header.address_family {
        rtnetlink::packet_route::AddressFamily::Inet => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        rtnetlink::packet_route::AddressFamily::Inet6 => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        _ => None,
    };
    let prefix_len = msg.header.destination_prefix_length;
    let attrs = &msg.attributes;
    for nla in attrs.iter() {
        if let rtnetlink::packet_route::route::RouteAttribute::Destination(addr) = nla {
            if let rtnetlink::packet_route::route::RouteAddress::Inet(ip) = addr {
                net_addr = Some(IpAddr::V4(*ip));
            } else if let rtnetlink::packet_route::route::RouteAddress::Inet6(ip) = addr {
                net_addr = Some(IpAddr::V6(*ip));
            }
        }
    }

    if let Some(addr) = net_addr {
        return create_cidr(addr, prefix_len);
    }

    Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "failed to find destination in message attributes").into())
}

fn bool_to_ip_family(is_ipv6: bool) -> AddressFamily {
    if is_ipv6 { AddressFamily::Inet6 } else { AddressFamily::Inet }
}

fn get_table_id(table_name: String) -> Result<u32> {
    if let Ok(table_id) = u32::from_str(table_name.as_str()) {
        return Ok(table_id);
    }

    match table_name.as_str() {
        "default" => return Ok(253),
        "main" => return Ok(254),
        "local" => return Ok(255),
        _ => {}
    }

    for path in ["/etc/iproute2/rt_tables", "/usr/share/iproute2/rt_tables"] {
        if let Ok(rt_tables) = parse_rt_tables(String::from(path))
            && let Some(&id) = rt_tables.get(&table_name)
        {
            return Ok(id);
        }
    }

    Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("Routing table '{table_name}' not found")).into())
}

/// Parses the /etc/iproute2/rt_tables file and returns a map of table ID to name.
fn parse_rt_tables<P: AsRef<Path>>(path: P) -> Result<HashMap<String, u32>> {
    let file = File::open(path)?;
    let reader = std::io::BufReader::new(file);

    let mut table_map = HashMap::new();
    // Defaults cf. https://github.com/iproute2/iproute2/blob/d30f38d5d752abe12174b1ea05707bcf86f3d305/lib/rt_names.c#L508
    table_map.insert("default".to_string(), 253);
    table_map.insert("main".to_string(), 254);
    table_map.insert("local".to_string(), 255);

    for line in reader.lines() {
        let line = line?;
        let line = line.trim();

        // Skip empty lines and comments
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 2 {
            log::debug!("Warning: skipping malformed line: {line}");
            continue;
        }

        match parts[0].parse::<u32>() {
            Ok(id) => {
                table_map.insert(parts[1].to_string(), id);
            }
            Err(_) => {
                log::debug!("Warning: invalid table ID in line: {line}");
            }
        }
    }

    Ok(table_map)
}

/// Retrieves a route message for the given CIDR and routing table.
async fn ip_route_get(search_cidr: &IpCidr, table: u32, strict: bool) -> Result<Option<RouteMessage>> {
    Ok(ip_route_get_all(search_cidr, table, strict).await?.into_iter().next())
}

async fn ip_route_get_all(search_cidr: &IpCidr, table: u32, strict: bool) -> Result<Vec<RouteMessage>> {
    let ip_version = bool_to_ip_family(search_cidr.is_ipv6());
    let route_messages = ip_route_show(ip_version, table).await?;
    let mut matching_routes = Vec::new();
    for msg in route_messages {
        let route_cidr = route_msg_to_cidr(&msg)?;
        if strict && route_cidr == *search_cidr
            || !strict && route_cidr.contains(&search_cidr.first_address()) && route_cidr.contains(&search_cidr.last_address())
        {
            matching_routes.push(msg);
        }
    }
    Ok(matching_routes)
}

async fn ip_route_lookup(destination: IpAddr) -> Result<Option<RouteMessage>> {
    netlink_do(async |handle| {
        let prefix_length = if destination.is_ipv4() { 32 } else { 128 };
        let query = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(destination, prefix_length)
            .build();
        let mut routes = handle.route().lookup(query)?.execute();
        Ok(routes.try_next().await?)
    })
    .await
}

fn is_route_already_exists(error: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    if let Some(rtnetlink::Error::NetlinkError(error)) = error.downcast_ref::<rtnetlink::Error>() {
        return error.code == -(nix::errno::Errno::EEXIST as i32);
    }
    if let Some(io_error) = error.downcast_ref::<std::io::Error>() {
        return io_error.kind() == std::io::ErrorKind::AlreadyExists;
    }
    false
}

fn validate_fwmark_table(table: u32) -> Result<()> {
    if matches!(table, 0 | 253 | 254 | 255) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("routing table {table} is reserved and cannot be used for socket fwmark routing"),
        )
        .into());
    }
    Ok(())
}

async fn route_exists(route: &IpCidr, table: u32, strict: bool) -> Result<bool> {
    Ok(ip_route_get(route, table, strict).await?.is_some())
}

fn create_cidr(addr: IpAddr, len: u8) -> Result<IpCidr> {
    match IpCidr::new(addr, len) {
        Ok(cidr) => Ok(cidr),
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("failed to convert {addr}/{len} to CIDR")).into()),
    }
}

fn write_buffer_to_fd(fd: std::os::fd::BorrowedFd<'_>, data: &[u8]) -> Result<()> {
    let mut written = 0;
    loop {
        if written >= data.len() {
            break;
        }
        written += nix::unistd::write(fd, &data[written..])?;
    }
    Ok(())
}

fn write_nameserver(fd: std::os::fd::BorrowedFd<'_>, tun_gateway: Option<IpAddr>) -> Result<()> {
    let tun_gateway = tun_gateway.unwrap_or_else(|| "198.18.0.1".parse().unwrap());
    let data = format!("nameserver {tun_gateway}\n");
    write_buffer_to_fd(fd, data.as_bytes())?;
    Ok(())
}

fn ip_forwarding_file_path(ipv6: bool) -> &'static str {
    if ipv6 {
        "/proc/sys/net/ipv6/conf/all/forwarding"
    } else {
        "/proc/sys/net/ipv4/ip_forward"
    }
}

fn ip_fowarding_enabled(ipv6: bool) -> Result<bool> {
    let path = ip_forwarding_file_path(ipv6);
    Ok(bytes_to_string(fs::read(path)?)?.trim() == "1")
}

fn configure_ip_forwarding(ipv6: bool, enable: bool) -> Result<()> {
    let path = ip_forwarding_file_path(ipv6);
    fs::write(path, if enable { "1\n" } else { "0\n" })?;
    Ok(())
}

/// Creates an empty file if the path does not exist and returns the path of the new file. If the
/// path is a dangling symlink, this is the path of its target.
fn create_if_missing(path: &Path) -> std::io::Result<Option<PathBuf>> {
    if path.try_exists()? {
        return Ok(None);
    }
    let file = File::options().write(true).create(true).truncate(false).open(path)?;
    // Do not depend on the umask, as all users need to be able to read the file.
    file.set_permissions(Permissions::from_mode(0o644))?;
    path.canonicalize().map(Some)
}

fn setup_resolv_conf(restore: &mut TproxyStateInner) -> Result<()> {
    let tun_gateway = restore.tproxy_args.as_ref().map(|args| args.tun_gateway);
    // The file may not exist, e.g. if the machine has no network interface but the tun device.
    // However, it is needed as a mount point and for writing to it directly.
    restore.remove_resolvconf = create_if_missing(ETC_RESOLV_CONF_FILE.as_ref())
        .map_err(|err| std::io::Error::new(err.kind(), format!("failed to create {ETC_RESOLV_CONF_FILE}: {err}")))?;
    // We use a mount here because software like NetworkManager is known to fiddle with the
    // resolv.conf file and restore it to its original state.
    // Example: https://stackoverflow.com/q/51784208
    // Using a readonly bind mount, we can pin our configuration without having the user update
    // the NetworkManager configuration.
    let file = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o644))
        .rand_bytes(32)
        .tempfile()?;
    write_nameserver(file.as_fd(), tun_gateway)?;
    let source = format!("/proc/self/fd/{}", file.as_raw_fd());
    let flags = nix::mount::MsFlags::MS_BIND;
    let mount1 = nix::mount::mount(source.as_str().into(), ETC_RESOLV_CONF_FILE, "".into(), flags, "".into());
    if mount1.is_ok() {
        restore.umount_resolvconf = true;
        let flags = nix::mount::MsFlags::MS_REMOUNT | nix::mount::MsFlags::MS_RDONLY | nix::mount::MsFlags::MS_BIND;
        if nix::mount::mount("".into(), ETC_RESOLV_CONF_FILE, "".into(), flags, "".into()).is_err() {
            log::warn!("failed to remount /etc/resolv.conf as readonly");
        }
    }
    drop(file);
    if mount1.is_err() {
        log::warn!("failed to bind mount custom resolv.conf onto /etc/resolv.conf, resorting to direct write");

        restore.restore_resolvconf_content = Some(fs::read(ETC_RESOLV_CONF_FILE)?);

        // Older versions chmod'ed /etc/resolv.conf to 0444 on this path, which made the
        // write here fail with EACCES on every subsequent start in containers that
        // drop CAP_DAC_OVERRIDE (e.g. Docker's bind-mounted resolv.conf). Restore
        // writability before reopening.
        let write_mode = nix::sys::stat::Mode::from_bits(0o644).unwrap();
        let flags = nix::fcntl::OFlag::O_WRONLY | nix::fcntl::OFlag::O_CLOEXEC | nix::fcntl::OFlag::O_TRUNC;
        let fd = match nix::fcntl::open(ETC_RESOLV_CONF_FILE, flags, write_mode) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::EACCES) => {
                // Recover from the 0444 mode left behind by older versions (see comment above).
                fs::set_permissions(ETC_RESOLV_CONF_FILE, Permissions::from_mode(0o644))?;
                nix::fcntl::open(ETC_RESOLV_CONF_FILE, flags, write_mode)?
            }
            Err(err) => return Err(err.into()),
        };
        write_nameserver(fd.as_fd(), tun_gateway)?;
    }
    Ok(())
}

async fn do_bypass_ip(state: &mut TproxyStateInner, ip: &IpCidr) -> Result<bool> {
    let route_info = ip_route_show(bool_to_ip_family(ip.is_ipv6()), ROUTING_TABLE_MAIN).await?;

    let cidr = *ip;

    for route_message in route_info {
        let route_cidr = match route_msg_to_cidr(&route_message) {
            Ok(cidr) => cidr,
            Err(_) => {
                log::debug!("failed to convert route message to CIDR: {route_message:?}");
                continue;
            }
        };

        // If the route does not contain the target CIDR, it is not interesting for us.
        if !route_cidr.contains(&cidr.first_address()) || !route_cidr.contains(&cidr.last_address()) {
            continue;
        }

        // The IP address is routed through a more specific route than the default route.
        // In this case, there is nothing to do.
        if route_cidr.network_length() != 0 {
            break;
        }

        let mut new_route_message = route_message.clone();
        let dst_attr = rtnetlink::packet_route::route::RouteAttribute::Destination(match cidr.first_address() {
            IpAddr::V4(ip) => rtnetlink::packet_route::route::RouteAddress::Inet(ip),
            IpAddr::V6(ip) => rtnetlink::packet_route::route::RouteAddress::Inet6(ip),
        });
        new_route_message.header.destination_prefix_length = cidr.network_length();

        let mut dst_index = None;
        new_route_message.attributes.iter().enumerate().for_each(|(i, nla)| {
            if let rtnetlink::packet_route::route::RouteAttribute::Destination(_) = nla {
                dst_index = Some(i);
            }
        });

        match dst_index {
            Some(index) => new_route_message.attributes[index] = dst_attr,
            None => new_route_message.attributes.push(dst_attr),
        }

        let result = ip_route_add_msg(&new_route_message).await;
        let mut route_exists = false;

        if let Err(err) = &result {
            route_exists = is_route_already_exists(err.as_ref());
            if !route_exists {
                result?;
            }
        }

        if !route_exists {
            log::debug!("added bypass route: {new_route_message:?}");
            state.remove_routes.push(new_route_message);
        } else {
            log::debug!("bypass route already exists: {new_route_message:?}");
        }

        return Ok(true);
    }
    Ok(false)
}

fn setup_gateway_mode(state: &mut TproxyStateInner, tun_name: &String) -> Result<()> {
    // sudo iptables -t nat -A POSTROUTING -o "tun_name" -j MASQUERADE
    let args = &["-t", "nat", "-A", "POSTROUTING", "-o", tun_name.as_str(), "-j", "MASQUERADE"];
    run_command("iptables", args)?;

    // sudo iptables -A FORWARD -o "tun_name" -j ACCEPT
    let args = &["-A", "FORWARD", "-o", tun_name.as_str(), "-j", "ACCEPT"];
    run_command("iptables", args)?;

    // sudo iptables -A FORWARD -i "tun_name" -o "default_interface" -m state --state RELATED,ESTABLISHED -j ACCEPT
    let args = &[
        "-A",
        "FORWARD",
        "-i",
        tun_name.as_str(),
        "-m",
        "state",
        "--state",
        "RELATED,ESTABLISHED",
        "-j",
        "ACCEPT",
    ];
    run_command("iptables", args)?;

    if !ip_fowarding_enabled(false)? {
        log::debug!("IP forwarding not enabled");
        configure_ip_forwarding(false, true)?;

        state.restore_ip_forwarding = true;
    }

    let mut restore_gateway_mode = Vec::new();

    // sudo iptables -t nat -D POSTROUTING -o "tun_name" -j MASQUERADE
    restore_gateway_mode.push(format!("-t nat -D POSTROUTING -o {tun_name} -j MASQUERADE"));

    // sudo iptables -D FORWARD -o "tun_name" -j ACCEPT
    restore_gateway_mode.push(format!("-D FORWARD -o {tun_name} -j ACCEPT"));

    // sudo iptables -D FORWARD -i "tun_name" -m state --state RELATED,ESTABLISHED -j ACCEPT
    restore_gateway_mode.push(format!("-D FORWARD -i {tun_name} -m state --state RELATED,ESTABLISHED -j ACCEPT"));

    state.restore_gateway_mode = Some(restore_gateway_mode);
    log::debug!("restore gateway mode: {:?}", state.restore_gateway_mode);

    Ok(())
}

async fn setup_fwmark_table(state: &mut TproxyStateInner, tproxy_args: &TproxyArgs) -> Result<()> {
    let Some(fwmark) = tproxy_args.socket_fwmark else {
        return Err(Box::new(std::io::Error::other("fwmark is None")));
    };

    let table = get_table_id(tproxy_args.socket_fwmark_table.clone())?;
    validate_fwmark_table(table)?;

    let restore_ipv4_routes = ip_route_show(AddressFamily::Inet, table).await?;
    let restore_ipv6_routes = ip_route_show(AddressFamily::Inet6, table).await?;
    let ipv4_routes = ip_route_show(AddressFamily::Inet, ROUTING_TABLE_MAIN).await?;
    let ipv6_routes = ip_route_show(AddressFamily::Inet6, ROUTING_TABLE_MAIN).await?;

    // sudo ip rule add fwmark "mark" table "table"
    let ipv4_rule = ip_rule_add(AddressFamily::Inet, fwmark, table).await?;
    state.restore_socket_fwmark.push(crate::FwmarkRestore {
        ip_version: AddressFamily::Inet,
        fwmark,
        table,
        rule: ipv4_rule,
        restore_routes: restore_ipv4_routes,
        route_table_modified: false,
    });

    let ipv6_rule = ip_rule_add(AddressFamily::Inet6, fwmark, table).await?;
    state.restore_socket_fwmark.push(crate::FwmarkRestore {
        ip_version: AddressFamily::Inet6,
        fwmark,
        table,
        rule: ipv6_rule,
        restore_routes: restore_ipv6_routes,
        route_table_modified: false,
    });

    // Preserve routes already in the requested table, then claim it with
    // snapshots of the main table.
    let ipv4_restore = state
        .restore_socket_fwmark
        .iter_mut()
        .find(|entry| entry.ip_version == AddressFamily::Inet && entry.table == table)
        .ok_or_else(|| std::io::Error::other("missing IPv4 fwmark restore state"))?;
    ipv4_restore.route_table_modified = true;
    ip_route_flush(table, AddressFamily::Inet).await?;

    let ipv6_restore = state
        .restore_socket_fwmark
        .iter_mut()
        .find(|entry| entry.ip_version == AddressFamily::Inet6 && entry.table == table)
        .ok_or_else(|| std::io::Error::other("missing IPv6 fwmark restore state"))?;
    ipv6_restore.route_table_modified = true;
    ip_route_flush(table, AddressFamily::Inet6).await?;

    for route in ipv4_routes.iter().chain(ipv6_routes.iter()) {
        let mut cloned_route = route.clone();

        cloned_route.header.table = 0;

        let mut tbl_index = None;
        cloned_route.attributes.iter().enumerate().for_each(|(i, nla)| {
            if let rtnetlink::packet_route::route::RouteAttribute::Table(_) = nla {
                tbl_index = Some(i);
            }
        });

        if let Some(tbl_index) = tbl_index {
            cloned_route.attributes[tbl_index] = rtnetlink::packet_route::route::RouteAttribute::Table(table);
        } else {
            cloned_route
                .attributes
                .push(rtnetlink::packet_route::route::RouteAttribute::Table(table));
        }

        ip_route_add_msg(&cloned_route).await?;
    }

    log::debug!("restore socket fwmark: {:?}", state.restore_socket_fwmark);

    Ok(())
}

async fn detect_routing_loop(proxy_cidr: &IpCidr, tun_name: &str) -> Result<()> {
    let tun_interface_id = ip_link_get_index(tun_name).await?;
    log::debug!("tun ({tun_name}) interface id: {tun_interface_id}");
    let mut routing_loop = false;

    let proxy_route = ip_route_lookup(proxy_cidr.first_address()).await?;
    if let Some(route) = proxy_route {
        route.attributes.iter().for_each(|nla| {
            if let rtnetlink::packet_route::route::RouteAttribute::Oif(index) = nla {
                log::debug!("proxy route output interface index: {index}");
                if *index == tun_interface_id {
                    routing_loop = true;
                }
            }
        });
        if routing_loop {
            return Err(std::io::Error::other("routing loop detected".to_string()).into());
        }
    } else {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("route to proxy {proxy_cidr} not found")).into());
    }
    Ok(())
}

pub(crate) async fn _tproxy_setup_inner(tproxy_args: &TproxyArgs, state: &mut TproxyStateInner) -> Result<()> {
    let tun_name = &tproxy_args.tun_name;

    let proxy_cidr = IpCidr::new_host(tproxy_args.proxy_addr.ip());

    flush_dns_cache()?;

    // check for gateway mode
    if tproxy_args.gateway_mode {
        setup_gateway_mode(state, tun_name)?;
    }

    // check for socket fwmark
    if tproxy_args.socket_fwmark.is_some() {
        setup_fwmark_table(state, tproxy_args).await?;
    }

    // sudo ip link set tun0 up
    ip_link_set_up(tun_name).await?;

    for ip in tproxy_args.bypass_ips.iter() {
        do_bypass_ip(state, ip).await?;
    }

    if tproxy_args.bypass_ips.is_empty() {
        do_bypass_ip(state, &proxy_cidr).await?;
    }

    if tproxy_args.ipv4_default_route {
        if !route_exists(&IPV4_DEFAULT_ROUTE, ROUTING_TABLE_MAIN, true).await? {
            state
                .remove_routes
                .push(ip_route_add(&IPV4_DEFAULT_ROUTE, tun_name, ROUTING_TABLE_MAIN).await?);
        } else {
            state
                .remove_routes
                .push(ip_route_add(&IPV4_SPACE_LOWER, tun_name, ROUTING_TABLE_MAIN).await?);
            state
                .remove_routes
                .push(ip_route_add(&IPV4_SPACE_UPPER, tun_name, ROUTING_TABLE_MAIN).await?);
        }
    } else {
        // If IPv4 is not enabled, we do not want IPv4 traffic to bypass the proxy if a route
        // already exists.
        let default_routes = ip_route_get_all(&IPV4_DEFAULT_ROUTE, ROUTING_TABLE_MAIN, true).await?;
        if default_routes.is_empty() {
            log::debug!("no IPv4 default route found");
        }
        for msg in default_routes {
            ip_route_del_msg(&msg).await?;
            state.restore_routes.push(msg);
        }
    }

    if tproxy_args.ipv6_default_route {
        if !route_exists(&IPV6_DEFAULT_ROUTE, ROUTING_TABLE_MAIN, true).await? {
            state
                .remove_routes
                .push(ip_route_add(&IPV6_DEFAULT_ROUTE, tun_name, ROUTING_TABLE_MAIN).await?);
        } else {
            state
                .remove_routes
                .push(ip_route_add(&IPV6_SPACE_LOWER, tun_name, ROUTING_TABLE_MAIN).await?);
            state
                .remove_routes
                .push(ip_route_add(&IPV6_SPACE_UPPER, tun_name, ROUTING_TABLE_MAIN).await?);
        }
    } else {
        // If IPv6 is not enabled, we do not want IPv6 traffic to bypass the proxy if a route
        // already exists.
        let default_routes = ip_route_get_all(&IPV6_DEFAULT_ROUTE, ROUTING_TABLE_MAIN, true).await?;
        if default_routes.is_empty() {
            log::debug!("no IPv6 default route found");
        }
        for msg in default_routes {
            ip_route_del_msg(&msg).await?;
            state.restore_routes.push(msg);
        }
    }

    setup_resolv_conf(state)?;

    if !tproxy_args.skip_routing_loop_check {
        detect_routing_loop(&proxy_cidr, tun_name).await?;
    }

    Ok(())
}

pub(crate) async fn _tproxy_setup(tproxy_args: &TproxyArgs) -> Result<TproxyStateInner> {
    let mut state: TproxyStateInner = TproxyStateInner {
        tproxy_args: Some(tproxy_args.clone()),
        ..Default::default()
    };
    let result = _tproxy_setup_inner(tproxy_args, &mut state).await;
    if result.is_err() {
        let remove_result = _tproxy_remove(&mut state).await;
        if let Err(remove_result) = &remove_result {
            log::error!("tproxy removal failed: {remove_result}");
        }
        result?;
    }
    Ok(state)
}

pub(crate) async fn _tproxy_remove(state: &mut TproxyStateInner) -> Result<()> {
    if state.tproxy_removed_done {
        return Ok(());
    }

    let tproxy_args = state
        .tproxy_args
        .as_ref()
        .ok_or(std::io::Error::new(std::io::ErrorKind::InvalidData, "tproxy_args is None"))?;

    for route in &state.restore_routes {
        log::debug!("restoring route: {route:?}");
        if let Err(err) = ip_route_add_msg(route).await {
            log::debug!("ip route add {route:?} error: {err}");
        }
    }

    for route in &state.remove_routes {
        log::debug!("removing route: {route:?}");
        if let Err(err) = ip_route_del_msg(route).await {
            log::debug!("ip route del {route:?} error: {err}");
        }
    }

    if let Some(gateway_restore) = &state.restore_gateway_mode {
        for restore in gateway_restore {
            log::debug!("restore gateway mode: iptables {restore}");

            if let Err(_err) = run_command("iptables", &restore.split(' ').collect::<Vec<&str>>()) {
                log::debug!("command \"iptables {restore}\" error: {_err}");
            }
        }
    }

    let mut fwmark_cleanup_error: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    for entry in &mut state.restore_socket_fwmark {
        log::debug!(
            "restore socket fwmark: ip rule del {} table {} (v: {:?})",
            entry.fwmark,
            entry.table,
            entry.ip_version
        );

        if let Err(err) = ip_rule_del(&entry.rule).await {
            log::debug!("ip rule del fwmark {} (v: {:?}) error: {err}", entry.fwmark, entry.ip_version);
            if fwmark_cleanup_error.is_none() {
                fwmark_cleanup_error = Some(err);
            }
        }

        if entry.route_table_modified {
            let mut restored = match ip_route_flush(entry.table, entry.ip_version).await {
                Ok(()) => true,
                Err(err) => {
                    log::debug!("ip route flush table {} (v: {:?}) error: {err}", entry.table, entry.ip_version);
                    if fwmark_cleanup_error.is_none() {
                        fwmark_cleanup_error = Some(err);
                    }
                    false
                }
            };
            for route in &entry.restore_routes {
                if let Err(err) = ip_route_add_msg(route).await
                    && !is_route_already_exists(err.as_ref())
                {
                    log::debug!("restoring fwmark table route {route:?} error: {err}");
                    if fwmark_cleanup_error.is_none() {
                        fwmark_cleanup_error = Some(err);
                    }
                    restored = false;
                }
            }
            if restored {
                entry.route_table_modified = false;
            }
        }
    }

    if state.restore_ip_forwarding {
        log::debug!("restore ip forwarding");

        if let Err(_err) = configure_ip_forwarding(false, false) {
            log::debug!("error restoring IP forwarding: {_err}");
        }
    }

    log::debug!("deleting link: {}", tproxy_args.tun_name);
    // sudo ip link del tun0
    if let Err(err) = ip_link_del(&tproxy_args.tun_name).await {
        log::debug!("ip link del {} error: {err}", tproxy_args.tun_name);
    }

    if state.umount_resolvconf {
        log::debug!("unmounting {ETC_RESOLV_CONF_FILE}");
        nix::mount::umount(ETC_RESOLV_CONF_FILE)?;
    }

    if let Some(data) = &state.restore_resolvconf_content {
        fs::write(ETC_RESOLV_CONF_FILE, data)?;
    }

    if let Some(path) = state.remove_resolvconf.take() {
        log::debug!("removing {}", path.display());
        if let Err(err) = fs::remove_file(&path) {
            log::debug!("removing {} error: {err}", path.display());
        }
    }

    flush_dns_cache()?;

    if let Some(err) = fwmark_cleanup_error {
        return Err(err);
    }
    state.tproxy_removed_done = true;
    Ok(())
}

pub(crate) fn flush_dns_cache() -> Result<()> {
    // do nothing in linux
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_free_rule_priority_without_reusing_existing_values() {
        let used = HashSet::from([32760, 32761, 32762]);
        assert_eq!(find_free_rule_priority(&used), Some(32763));
    }

    #[test]
    fn reports_when_no_priority_before_main_rule_is_free() {
        let used = (32760..=32765).collect::<HashSet<_>>();
        assert_eq!(find_free_rule_priority(&used), None);
    }

    #[test]
    fn route_priority_reads_each_route_attribute() {
        let mut first = RouteMessage::default();
        first.attributes.push(rtnetlink::packet_route::route::RouteAttribute::Priority(100));
        let mut second = RouteMessage::default();
        second.attributes.push(rtnetlink::packet_route::route::RouteAttribute::Priority(50));

        assert_eq!(route_priority(&first), 100);
        assert_eq!(route_priority(&second), 50);
        assert!(route_priority(&second) < route_priority(&first));
    }

    #[test]
    fn route_sort_prefers_longest_prefix_before_priority() {
        let mut default = RouteMessage::default();
        default.header.destination_prefix_length = 0;
        default.attributes.push(rtnetlink::packet_route::route::RouteAttribute::Priority(1));
        let mut specific = RouteMessage::default();
        specific.header.destination_prefix_length = 8;
        specific
            .attributes
            .push(rtnetlink::packet_route::route::RouteAttribute::Priority(100));

        let mut routes = [default, specific];
        routes.sort_by(compare_routes);

        assert_eq!(routes[0].header.destination_prefix_length, 8);
    }

    #[test]
    fn rejects_reserved_fwmark_tables() {
        for table in [0, 253, 254, 255] {
            assert!(validate_fwmark_table(table).is_err());
        }
        assert!(validate_fwmark_table(100).is_ok());
    }

    #[test]
    fn resolves_builtin_routing_table_names() {
        assert_eq!(get_table_id("default".to_string()).unwrap(), 253);
        assert_eq!(get_table_id("main".to_string()).unwrap(), 254);
        assert_eq!(get_table_id("local".to_string()).unwrap(), 255);
    }

    #[test]
    fn creates_only_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("resolv.conf");

        assert_eq!(create_if_missing(&path).unwrap().as_ref(), Some(&path));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);

        fs::write(&path, "nameserver 192.0.2.1\n").unwrap();
        assert_eq!(create_if_missing(&path).unwrap(), None);
        assert_eq!(fs::read_to_string(&path).unwrap(), "nameserver 192.0.2.1\n");
    }

    #[test]
    fn creates_the_target_of_a_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().canonicalize().unwrap().join("target");
        let link = dir.path().join("resolv.conf");
        std::os::unix::fs::symlink("target", &link).unwrap();

        // The symlink is not what has been created, so it must not be what is removed afterwards.
        assert_eq!(create_if_missing(&link).unwrap(), Some(target));
        assert!(link.is_symlink());
        assert_eq!(create_if_missing(&link).unwrap(), None);
    }

    #[test]
    fn route_exists_error_recognizes_netlink_eexist() {
        let error = rtnetlink::Error::NetlinkError(rtnetlink::packet_core::ErrorMessage::new(
            -(nix::errno::Errno::EEXIST as i32),
            Vec::new(),
            Vec::new(),
        ));

        assert!(is_route_already_exists(&error));
    }

    #[test]
    fn route_lookup_includes_local_routes() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let loopback_index = runtime.block_on(ip_link_get_index("lo")).unwrap();
        let route = runtime.block_on(ip_route_lookup(Ipv4Addr::LOCALHOST.into())).unwrap().unwrap();

        assert_eq!(route.header.kind, rtnetlink::packet_route::route::RouteType::Local);
        assert!(route.attributes.iter().any(|attribute| {
            matches!(attribute, rtnetlink::packet_route::route::RouteAttribute::Oif(index) if *index == loopback_index)
        }));
    }
}
