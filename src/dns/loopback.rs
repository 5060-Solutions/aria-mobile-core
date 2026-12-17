//! Real SRV and address lookups, confined to a loopback DNS server.
use super::*;
use hickory_resolver::config::LookupIpStrategy;
use hickory_resolver::proto::{
    op::Message,
    rr::{rdata::A, Name, Record, RecordType},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn answer(packet: &[u8], tcp: bool) -> Vec<u8> {
    let query = Message::from_vec(packet).unwrap();
    let question = &query.queries[0];
    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
    reply.metadata.recursion_available = true;
    reply.add_query(question.clone());
    let host = Name::from_ascii("phone.example.test.").unwrap();
    match question.query_type() {
        RecordType::SRV => {
            assert_eq!(
                *question.name(),
                Name::from_ascii("_sips._tcp.example.test.").unwrap()
            );
            if tcp {
                reply.add_answer(Record::from_rdata(
                    question.name().clone(),
                    90,
                    RData::SRV(SRV::new(12, 8, 5091, host)),
                ));
            } else {
                reply.metadata.truncation = true;
            }
        }
        RecordType::A => {
            assert_eq!(*question.name(), host);
            reply.add_answer(Record::from_rdata(
                host,
                20,
                RData::A(A::new(192, 0, 2, 45)),
            ));
        }
        other => panic!("unexpected query {other:?}"),
    }
    reply.to_vec().unwrap()
}

#[tokio::test]
async fn truncated_srv_retries_over_tcp_and_uses_the_shorter_address_ttl() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let mut ns = NameServerConfig::udp_and_tcp(addr.ip());
    for connection in &mut ns.connections {
        connection.port = addr.port();
    }
    let cfg = ResolverConfig::from_parts(None, vec![], vec![ns]);
    let mut opts = SrvResolver::opts();
    opts.ip_strategy = LookupIpStrategy::Ipv4Only;
    let client = MobileResolver::builder_with_config(cfg, PlatformDns::default())
        .with_options(opts)
        .build()
        .unwrap();
    let resolver = SrvResolver::new();
    *resolver.resolver.lock().unwrap() = Some(Arc::new(client));

    let serve = async {
        let mut buf = [0; 2048];
        loop {
            tokio::select! {
                received = udp.recv_from(&mut buf) => {
                    let (n, peer) = received.unwrap();
                    udp.send_to(&answer(&buf[..n], false), peer).await.unwrap();
                }
                accepted = tcp.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    let len = stream.read_u16().await.unwrap() as usize;
                    stream.read_exact(&mut buf[..len]).await.unwrap();
                    let reply = answer(&buf[..len], true);
                    stream.write_u16(reply.len().try_into().unwrap()).await.unwrap();
                    stream.write_all(&reply).await.unwrap();
                }
            }
        }
    };
    let result = tokio::select! {
        _ = serve => unreachable!(),
        response = tokio::time::timeout(Duration::from_secs(5), resolver.lookup_srv("_sips._tcp.example.test.")) => response.unwrap().unwrap(),
    };
    let (targets, ttl) = result;
    assert_eq!(targets.len(), 1);
    let target = &targets[0];
    assert_eq!(target.addr, "192.0.2.45:5091".parse().unwrap());
    assert_eq!(target.host, "phone.example.test");
    assert_eq!((target.priority, target.weight), (12, 8));
    assert!(ttl > MIN_TTL && ttl <= Duration::from_secs(20), "{ttl:?}");
}
