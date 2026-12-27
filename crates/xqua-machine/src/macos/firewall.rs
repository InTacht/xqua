//! The firewall rules for job users, and the check that they work.
//!
//! The rules live only in memory, in an anchor that the standard rules of macOS already
//! read. So `/etc/pf.conf` stays as it is.

use std::{
    collections::BTreeSet,
    net::{IpAddr, TcpStream},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use xqua_os::{Error, Result};

use super::{CALL_LIMIT, Call, FIRST_ID, IFCONFIG, JobId, LAST_ID, Mac, NC, PFCTL, SCUTIL, done};

const ANCHOR: &str = "com.apple/xqua";
/// Seconds after which the rules are loaded again also without a change.
pub(crate) const FIREWALL_AGE: u64 = 60;
/// Reached by a job, if it reaches the internet.
const OUTSIDE: [&str; 2] = ["api.github.com", "443"];
/// Private ranges, addresses of the link, and multicast.
const CLOSED: &str = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, \
     169.254.0.0/16, 224.0.0.0/4, 255.255.255.255, fc00::/7, fe80::/10, ff00::/8";

/// The reference that keeps the firewall on. It ends with the boot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Enabled {
    pub(crate) boot: String,
    pub(crate) token: String,
}

impl Mac<'_> {
    /// The rules for the present addresses and resolvers of this Mac.
    pub(crate) fn firewall_rules(&self) -> Result<String> {
        let own = self.own_addresses()?;
        let dns = done(SCUTIL, self.root(SCUTIL, &["--dns"])?)?;
        Ok(rules(&resolvers(&dns.stdout), &own))
    }

    pub(crate) fn own_addresses(&self) -> Result<BTreeSet<IpAddr>> {
        let output = done(IFCONFIG, self.root(IFCONFIG, &["-a"])?)?;
        Ok(addresses(&output.stdout))
    }

    /// Load `rules`, and turn the firewall on. `held` is the reference that this helper
    /// has, if any. Returns the one that it has now.
    pub(crate) fn load_firewall(
        &self,
        rules: &str,
        held: Option<&Enabled>,
        boot: &str,
    ) -> Result<Enabled> {
        let load = Call {
            program: PFCTL,
            args: &["-a", ANCHOR, "-f", "-"],
            user: None,
            input: rules,
            limit: CALL_LIMIT,
            interrupt: false,
        };
        done(PFCTL, self.run(load)?)?;
        let info = done(PFCTL, self.root(PFCTL, &["-s", "info"])?)?;
        let on = info.stdout.contains("Status: Enabled");
        if let Some(held) = held.filter(|held| on && held.boot == boot) {
            return Ok(held.clone());
        }
        let output = done(PFCTL, self.root(PFCTL, &["-E"])?)?;
        let text = format!("{}\n{}", output.stdout, output.stderr);
        let token = text.lines().find_map(|line| {
            let token = line.trim().strip_prefix("Token")?.trim_start();
            let token = token.strip_prefix(':')?.trim();
            let number = !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit());
            number.then(|| token.to_string())
        });
        let token = token.ok_or_else(|| {
            Error::operational("machine.firewall", "pfctl did not name its reference")
        })?;
        let boot = boot.to_string();
        Ok(Enabled { boot, token })
    }

    /// Remove the rules, and give the reference back. The firewall goes off if nobody
    /// else needs it.
    pub(crate) fn unload_firewall(&self, held: Option<&Enabled>, boot: &str) -> Result<()> {
        done(PFCTL, self.root(PFCTL, &["-a", ANCHOR, "-F", "rules"])?)?;
        if let Some(held) = held.filter(|held| held.boot == boot) {
            done(PFCTL, self.root(PFCTL, &["-X", &held.token])?)?;
        }
        Ok(())
    }

    /// Fail unless a job user is kept from an address of this Mac and reaches the
    /// internet.
    pub(crate) fn probe_network(&self, name: &str, id: JobId) -> Result<()> {
        let failed = |message: String| Error::operational("machine.network_open", message);
        let own = self.own_addresses()?.into_iter().find_map(|ip| match ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        });
        let own = own.ok_or_else(|| failed("this Mac has no IPv4 address".to_string()))?;
        let port = self.system.listen(own).and_then(|listener| {
            let address = listener.local_addr()?;
            // Otherwise a port that nobody can reach would look like a good firewall.
            TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
            Ok((address.port().to_string(), listener))
        });
        let (port, listener) =
            port.map_err(|error| failed(format!("the check at {own} failed: {error}")))?;
        let own = own.to_string();
        // `-w` does not limit the time to connect, and the firewall drops without a word.
        let inside = self.user(name, id, NC, &["-z", "-G", "5", "-w", "5", &own, &port])?;
        drop(listener);
        // Any other failure says nothing about the firewall.
        if inside.code != Some(1) {
            let code = inside.code;
            return Err(failed(format!(
                "a job user was not refused at {own} (nc ended with {code:?})"
            )));
        }
        let outside = ["-z", "-G", "10", "-w", "10", OUTSIDE[0], OUTSIDE[1]];
        let outside = self.user(name, id, NC, &outside)?;
        if outside.code != Some(0) {
            let message = format!("a job user does not reach {}", OUTSIDE[0]);
            return Err(failed(message));
        }
        Ok(())
    }
}

/// The addresses in the output of `ifconfig`, without loopback.
fn addresses(text: &str) -> BTreeSet<IpAddr> {
    let words = text.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        matches!(words.next()?, "inet" | "inet6").then(|| words.next())?
    });
    let found = words.filter_map(parse_address);
    found.filter(|address| !address.is_loopback()).collect()
}

/// The addresses in the output of `scutil --dns`.
fn resolvers(text: &str) -> BTreeSet<IpAddr> {
    let servers = text.lines().filter_map(|line| {
        let (key, value) = line.trim().split_once(':')?;
        key.starts_with("nameserver[").then(|| value.trim())
    });
    servers.filter_map(parse_address).collect()
}

/// An address, without the interface that can follow it.
fn parse_address(text: &str) -> Option<IpAddr> {
    text.split('%').next()?.parse().ok()
}

/// The range is written this way because `pfctl` rejects the form in its manual. Every
/// rule names users and not a group, because a job can leave its group.
fn rules(resolvers: &BTreeSet<IpAddr>, own: &BTreeSet<IpAddr>) -> String {
    let jobs = format!("user {} >< {}", FIRST_ID - 1, LAST_ID + 1);
    let list = |addresses: &BTreeSet<IpAddr>| {
        let texts: Vec<_> = addresses.iter().map(IpAddr::to_string).collect();
        texts.join(", ")
    };
    // By address: traffic to the other own addresses uses the interface `lo0` too.
    let mut text = format!(
        "pass quick proto tcp from any to {{ 127.0.0.0/8, ::1 }} {jobs} flags any no state\n\
         pass quick proto udp from any to {{ 127.0.0.0/8, ::1 }} {jobs} no state\n"
    );
    if !resolvers.is_empty() {
        let to = list(resolvers);
        text += &format!(
            "pass quick proto {{ tcp, udp }} from any to {{ {to} }} port 53 {jobs} keep state\n"
        );
    }
    let mut closed = CLOSED.to_string();
    if !own.is_empty() {
        closed = format!("{closed}, {}", list(own));
    }
    text += &format!(
        "block return quick proto {{ tcp, udp }} from any to {{ {closed} }} {jobs}\n\
         pass proto {{ tcp, udp }} from any to any {jobs} keep state\n"
    );
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_name_the_present_addresses_and_only_job_users() {
        let ifconfig = "lo0: flags=8049<UP> mtu 16384\n\
             \tinet 127.0.0.1 netmask 0xff000000\n\
             \tinet6 ::1 prefixlen 128\n\
             \tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1\n\
             en0: flags=8863<UP> mtu 1500\n\
             \tether 00:11:22:33:44:55\n\
             \tinet6 2001:db8::5 prefixlen 64 autoconf secured\n\
             \tinet 192.0.2.7 netmask 0xffffff00 broadcast 192.0.2.255\n";
        let own = addresses(ifconfig);
        let texts: Vec<_> = own.iter().map(IpAddr::to_string).collect();
        assert_eq!(texts, ["192.0.2.7", "2001:db8::5", "fe80::1"]);
        let dns = "resolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : fe80::2%en0\n  \
             if_index : 14 (en0)\n  flags    : Request A records\n";
        let dns = resolvers(dns);
        assert_eq!(dns.len(), 2);
        let text = rules(&dns, &own);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        for line in &lines {
            assert!(line.contains(" user 60999 >< 62000"), "{line}");
        }
        assert_eq!(
            lines[2],
            "pass quick proto { tcp, udp } from any to { 192.168.1.1, fe80::2 } port 53 user 60999 >< 62000 keep state"
        );
        assert!(
            lines[3].starts_with("block return quick proto { tcp, udp } from any to { 10.0.0.0/8,")
        );
        assert!(lines[3].contains("ff00::/8, 192.0.2.7, 2001:db8::5, fe80::1 } user"));
        assert!(rules(&BTreeSet::new(), &own).lines().count() == 4);
    }
}
