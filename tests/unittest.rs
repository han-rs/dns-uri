//! Unit tests

#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::panic)]
#![no_std]

extern crate alloc;
extern crate std;

use alloc::string::ToString;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::format;

use dns_uri::{Host, Uri};

const GOOGLE_DNS_IPV4_STRING: &str = "8.8.8.8";
const GOOGLE_DNS_IPV6_STRING: &str = "[2001:4860:4860::8888]";
const GOOGLE_DNS_HOSTNAME: &str = "dns.google";

const GOOGLE_DNS_IPV4: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const GOOGLE_DNS_IPV6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

// === Test: Regular DNS ===
#[test_case::test_case(
    GOOGLE_DNS_IPV4_STRING, GOOGLE_DNS_IPV4, 53, false, format!("udp://{GOOGLE_DNS_IPV4_STRING}:53")
)]
#[test_case::test_case(
    GOOGLE_DNS_IPV6_STRING, GOOGLE_DNS_IPV6, 53, false, format!("udp://{GOOGLE_DNS_IPV6_STRING}:53")
)]
#[test_case::test_case(
    format!("{GOOGLE_DNS_IPV4_STRING}:10053"), GOOGLE_DNS_IPV4, 10053, false, format!("udp://{GOOGLE_DNS_IPV4_STRING}:10053")
)]
#[test_case::test_case(
    format!("{GOOGLE_DNS_IPV6_STRING}:10053"), GOOGLE_DNS_IPV6, 10053, false, format!("udp://{GOOGLE_DNS_IPV6_STRING}:10053")
)]
#[test_case::test_case(
    format!("udp://{GOOGLE_DNS_IPV4_STRING}"), GOOGLE_DNS_IPV4, 53, false, format!("udp://{GOOGLE_DNS_IPV4_STRING}:53")
)]
#[test_case::test_case(
    format!("udp://{GOOGLE_DNS_IPV6_STRING}"), GOOGLE_DNS_IPV6, 53, false, format!("udp://{GOOGLE_DNS_IPV6_STRING}:53")
)]
#[test_case::test_case(
    format!("udp://{GOOGLE_DNS_IPV4_STRING}:10053"), GOOGLE_DNS_IPV4, 10053, false, format!("udp://{GOOGLE_DNS_IPV4_STRING}:10053")
)]
#[test_case::test_case(
    format!("udp://{GOOGLE_DNS_IPV6_STRING}:10053"), GOOGLE_DNS_IPV6, 10053, false, format!("udp://{GOOGLE_DNS_IPV6_STRING}:10053")
)]
#[test_case::test_case(
    format!("tcp://{GOOGLE_DNS_IPV4_STRING}"), GOOGLE_DNS_IPV4, 53, true, format!("tcp://{GOOGLE_DNS_IPV4_STRING}:53")
)]
#[test_case::test_case(
    format!("tcp://{GOOGLE_DNS_IPV6_STRING}"), GOOGLE_DNS_IPV6, 53, true, format!("tcp://{GOOGLE_DNS_IPV6_STRING}:53")
)]
#[test_case::test_case(
    format!("tcp://{GOOGLE_DNS_IPV4_STRING}:10053"), GOOGLE_DNS_IPV4, 10053, true, format!("tcp://{GOOGLE_DNS_IPV4_STRING}:10053")
)]
#[test_case::test_case(
    format!("tcp://{GOOGLE_DNS_IPV6_STRING}:10053"), GOOGLE_DNS_IPV6, 10053, true, format!("tcp://{GOOGLE_DNS_IPV6_STRING}:10053")
)]
fn test_dns(
    i: impl AsRef<str>,
    ideal_addr: IpAddr,
    ideal_port: u16,
    ideal_prefer_tcp: bool,
    ideal_formatted: impl AsRef<str>,
) {
    let i = i.as_ref();
    let ideal_formatted = ideal_formatted.as_ref();

    let actual_o = i.parse::<Uri>().expect("Failed to parse");

    // Verify that to_string works as well
    assert!(
        actual_o.to_string() == ideal_formatted,
        "actual: {actual_o}, but ideal {ideal_formatted}"
    );

    let Uri::Regular {
        addr, port, prefer_tcp, ..
    } = actual_o
    else {
        panic!("Expected Regular DNS server but got {actual_o:?}");
    };

    assert!(addr == ideal_addr, "actual: {addr:?} but ideal {ideal_addr:?}");
    assert!(port == ideal_port, "actual: {port:?} but ideal {ideal_port:?}");
    assert!(
        prefer_tcp == ideal_prefer_tcp,
        "actual: {prefer_tcp:?} but ideal {ideal_prefer_tcp:?}"
    );
}

// === Test: DNS over HTTPS or HTTP/3 ===
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_HOSTNAME}"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 443, None, false, format!("https://{GOOGLE_DNS_HOSTNAME}:443")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_HOSTNAME}/custom-endpoint"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 443, Some("/custom-endpoint"), false, format!("https://{GOOGLE_DNS_HOSTNAME}:443/custom-endpoint")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_HOSTNAME}:10443"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 10443, None, false, format!("https://{GOOGLE_DNS_HOSTNAME}:10443")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_HOSTNAME}:10443/custom-endpoint"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 10443, Some("/custom-endpoint"), false, format!("https://{GOOGLE_DNS_HOSTNAME}:10443/custom-endpoint")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_IPV4_STRING}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 443, None, false, format!("https://{GOOGLE_DNS_IPV4_STRING}:443")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_IPV4_STRING}/custom-endpoint"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 443, Some("/custom-endpoint"), false, format!("https://{GOOGLE_DNS_IPV4_STRING}:443/custom-endpoint")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_IPV4_STRING}:10443"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 10443, None, false, format!("https://{GOOGLE_DNS_IPV4_STRING}:10443")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_IPV4_STRING}:10443/custom-endpoint"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 10443, Some("/custom-endpoint"), false, format!("https://{GOOGLE_DNS_IPV4_STRING}:10443/custom-endpoint")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_IPV4_STRING}:10443?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, Some(GOOGLE_DNS_HOSTNAME.into())), 10443, None, false, format!("https://{GOOGLE_DNS_IPV4_STRING}:10443?sni={GOOGLE_DNS_HOSTNAME}")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_IPV4_STRING}:10443/?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, Some(GOOGLE_DNS_HOSTNAME.into())), 10443, Some("/"), false, format!("https://{GOOGLE_DNS_IPV4_STRING}:10443/?sni={GOOGLE_DNS_HOSTNAME}")
)]
#[test_case::test_case(
    format!("https://{GOOGLE_DNS_IPV4_STRING}:10443/custom-endpoint?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, Some(GOOGLE_DNS_HOSTNAME.into())), 10443, Some("/custom-endpoint"), false, format!("https://{GOOGLE_DNS_IPV4_STRING}:10443/custom-endpoint?sni={GOOGLE_DNS_HOSTNAME}")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_HOSTNAME}"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 443, None, true, format!("h3://{GOOGLE_DNS_HOSTNAME}:443")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_HOSTNAME}/custom-endpoint"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 443, Some("/custom-endpoint"), true, format!("h3://{GOOGLE_DNS_HOSTNAME}:443/custom-endpoint")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_HOSTNAME}:10443"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 10443, None, true, format!("h3://{GOOGLE_DNS_HOSTNAME}:10443")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_HOSTNAME}:10443/custom-endpoint"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 10443, Some("/custom-endpoint"), true, format!("h3://{GOOGLE_DNS_HOSTNAME}:10443/custom-endpoint")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_IPV4_STRING}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 443, None, true, format!("h3://{GOOGLE_DNS_IPV4_STRING}:443")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_IPV4_STRING}/custom-endpoint"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 443, Some("/custom-endpoint"), true, format!("h3://{GOOGLE_DNS_IPV4_STRING}:443/custom-endpoint")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 10443, None, true, format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443/custom-endpoint"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 10443, Some("/custom-endpoint"), true, format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443/custom-endpoint")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, Some(GOOGLE_DNS_HOSTNAME.into())), 10443, None, true, format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443?sni={GOOGLE_DNS_HOSTNAME}")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443/?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, Some(GOOGLE_DNS_HOSTNAME.into())), 10443, Some("/"), true, format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443/?sni={GOOGLE_DNS_HOSTNAME}")
)]
#[test_case::test_case(
    format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443/custom-endpoint?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, Some(GOOGLE_DNS_HOSTNAME.into())), 10443, Some("/custom-endpoint"), true, format!("h3://{GOOGLE_DNS_IPV4_STRING}:10443/custom-endpoint?sni={GOOGLE_DNS_HOSTNAME}")
)]
fn test_https(
    i: impl AsRef<str>,
    ideal_host: Host,
    ideal_port: u16,
    ideal_custom_http_endpoint: Option<&str>,
    ideal_force_http3: bool,
    ideal_formatted: impl AsRef<str>,
) {
    let i = i.as_ref();
    let ideal_formatted = ideal_formatted.as_ref();

    let actual_o = i.parse::<Uri>().expect("Failed to parse");

    // Verify that to_string works as well
    assert!(
        actual_o.to_string() == ideal_formatted,
        "actual: {actual_o}, but ideal: {ideal_formatted}",
    );

    let Uri::HTTPS {
        host,
        port,
        custom_http_endpoint,
        force_http3,
        ..
    } = actual_o
    else {
        panic!("Expected DoH server but got {actual_o:?}");
    };

    assert!(host == ideal_host, "actual: {host:?} but ideal {ideal_host:?}");
    assert!(port == ideal_port, "actual: {port:?} but ideal {ideal_port:?}");
    assert!(
        custom_http_endpoint.as_deref() == ideal_custom_http_endpoint,
        "actual: {custom_http_endpoint:?} but ideal {ideal_custom_http_endpoint:?}"
    );
    assert!(
        force_http3 == ideal_force_http3,
        "actual: {force_http3:?} but ideal {ideal_force_http3:?}"
    );
}

// === Test: DNS over TLS ===
#[test_case::test_case(
    format!("tls://{GOOGLE_DNS_HOSTNAME}"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 853, format!("tls://{GOOGLE_DNS_HOSTNAME}:853")
)]
#[test_case::test_case(
    format!("tls://{GOOGLE_DNS_HOSTNAME}:10853"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 10853, format!("tls://{GOOGLE_DNS_HOSTNAME}:10853")
)]
#[test_case::test_case(
    format!("tls://{GOOGLE_DNS_IPV4_STRING}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 853, format!("tls://{GOOGLE_DNS_IPV4_STRING}:853")
)]
#[test_case::test_case(
    format!("tls://{GOOGLE_DNS_IPV4_STRING}:10853"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 10853, format!("tls://{GOOGLE_DNS_IPV4_STRING}:10853")
)]
#[test_case::test_case(
    format!("tls://{GOOGLE_DNS_IPV4_STRING}:10853?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, Some(GOOGLE_DNS_HOSTNAME.into())), 10853, format!("tls://{GOOGLE_DNS_IPV4_STRING}:10853?sni={GOOGLE_DNS_HOSTNAME}")
)]
#[test_case::test_case(
    format!("tls://{GOOGLE_DNS_IPV6_STRING}"), Host::new_ip_addr(GOOGLE_DNS_IPV6, None), 853, format!("tls://{GOOGLE_DNS_IPV6_STRING}:853")
)]
#[test_case::test_case(
    format!("tls://{GOOGLE_DNS_IPV6_STRING}:10853"), Host::new_ip_addr(GOOGLE_DNS_IPV6, None), 10853, format!("tls://{GOOGLE_DNS_IPV6_STRING}:10853")
)]
#[test_case::test_case(
    format!("tls://{GOOGLE_DNS_IPV6_STRING}:10853?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV6, Some(GOOGLE_DNS_HOSTNAME.into())), 10853, format!("tls://{GOOGLE_DNS_IPV6_STRING}:10853?sni={GOOGLE_DNS_HOSTNAME}")
)]
fn test_tls(i: impl AsRef<str>, ideal_host: Host, ideal_port: u16, ideal_formatted: impl AsRef<str>) {
    let i = i.as_ref();
    let ideal_formatted = ideal_formatted.as_ref();

    let actual_o = i.parse::<Uri>().expect("Failed to parse");

    // Verify that to_string works as well
    assert!(
        actual_o.to_string() == ideal_formatted,
        "actual: {actual_o}, but ideal: {ideal_formatted}",
    );

    let Uri::TLS { host, port, .. } = actual_o else {
        panic!("Expected TLS server but got {actual_o:?}");
    };

    assert!(host == ideal_host, "actual: {host:?} but ideal {ideal_host:?}");
    assert!(port == ideal_port, "actual: {port:?} but ideal {ideal_port:?}");
}

// === Test: DNS over QUIC ===
#[test_case::test_case(
    format!("quic://{GOOGLE_DNS_HOSTNAME}"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 853, format!("quic://{GOOGLE_DNS_HOSTNAME}:853")
)]
#[test_case::test_case(
    format!("quic://{GOOGLE_DNS_HOSTNAME}:10853"), Host::new_server_name(GOOGLE_DNS_HOSTNAME.into()), 10853, format!("quic://{GOOGLE_DNS_HOSTNAME}:10853")
)]
#[test_case::test_case(
    format!("quic://{GOOGLE_DNS_IPV4_STRING}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 853, format!("quic://{GOOGLE_DNS_IPV4_STRING}:853")
)]
#[test_case::test_case(
    format!("quic://{GOOGLE_DNS_IPV4_STRING}:10853"), Host::new_ip_addr(GOOGLE_DNS_IPV4, None), 10853, format!("quic://{GOOGLE_DNS_IPV4_STRING}:10853")
)]
#[test_case::test_case(
    format!("quic://{GOOGLE_DNS_IPV4_STRING}:10853?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV4, Some(GOOGLE_DNS_HOSTNAME.into())), 10853, format!("quic://{GOOGLE_DNS_IPV4_STRING}:10853?sni={GOOGLE_DNS_HOSTNAME}")
)]
#[test_case::test_case(
    format!("quic://{GOOGLE_DNS_IPV6_STRING}"), Host::new_ip_addr(GOOGLE_DNS_IPV6, None), 853, format!("quic://{GOOGLE_DNS_IPV6_STRING}:853")
)]
#[test_case::test_case(
    format!("quic://{GOOGLE_DNS_IPV6_STRING}:10853"), Host::new_ip_addr(GOOGLE_DNS_IPV6, None), 10853, format!("quic://{GOOGLE_DNS_IPV6_STRING}:10853")
)]
#[test_case::test_case(
    format!("quic://{GOOGLE_DNS_IPV6_STRING}:10853?sni={GOOGLE_DNS_HOSTNAME}"), Host::new_ip_addr(GOOGLE_DNS_IPV6, Some(GOOGLE_DNS_HOSTNAME.into())), 10853, format!("quic://{GOOGLE_DNS_IPV6_STRING}:10853?sni={GOOGLE_DNS_HOSTNAME}")
)]
fn test_quic(i: impl AsRef<str>, ideal_host: Host, ideal_port: u16, ideal_formatted: impl AsRef<str>) {
    let i = i.as_ref();
    let ideal_formatted = ideal_formatted.as_ref();

    let actual_o = i.parse::<Uri>().expect("Failed to parse");

    // Verify that to_string works as well
    assert!(
        actual_o.to_string() == ideal_formatted,
        "actual: {actual_o}, but ideal: {ideal_formatted}",
    );

    let Uri::QUIC { host, port, .. } = actual_o else {
        panic!("Expected QUIC server but got {actual_o:?}");
    };

    assert!(host == ideal_host, "actual: {host:?} but ideal {ideal_host:?}");
    assert!(port == ideal_port, "actual: {port:?} but ideal {ideal_port:?}");
}
