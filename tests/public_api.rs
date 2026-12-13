//! The engine's types are usable from another Rust crate, not only through
//! the generated bindings.

use aria_mobile_core::{
    AriaMobileEngine, AudioCodec, CallDirection, CallInfo, CallState, CancelReason, GatewayConfig,
    MobileError, SipCredentials,
};

#[test]
fn public_types_are_reachable() {
    let config = GatewayConfig {
        base_url: "https://gw.example.com".into(),
        api_key: String::new(),
    };
    let engine = AriaMobileEngine::new(config);

    // Call waiting: listing calls and swapping between two of them.
    let calls: Vec<CallInfo> = engine.get_calls();
    assert!(calls.is_empty());
    assert!(engine.get_active_call().is_none());
    assert!(matches!(
        engine.swap_calls("incoming-a".into(), "outgoing-b".into()),
        Err(MobileError::InvalidState)
    ));

    // Attended transfer: refused locally, without a gateway, for calls that
    // do not exist; both calls named the same way is refused too.
    assert!(matches!(
        engine.transfer_attended("incoming-a".into(), "outgoing-b".into()),
        Err(MobileError::InvalidState)
    ));
    assert!(matches!(
        engine.transfer_attended("incoming-a".into(), "incoming-a".into()),
        Err(MobileError::InvalidState)
    ));
    assert!(MobileError::TransferUnsupported
        .to_string()
        .contains("cannot join"));

    let info = CallInfo {
        call_id: "outgoing-x".into(),
        remote_uri: "sip:1002@pbx.example.com".into(),
        remote_name: None,
        state: CallState::Ringing,
        direction: CallDirection::Outbound,
        muted: false,
        on_hold: false,
        duration_secs: 0,
        end_reason: None,
        in_conference: false,
        recording: false,
        codec: None,
        encrypted: false,
        cancel_reason: Some(CancelReason::RoundEnded),
    };
    assert_eq!(info.state, CallState::Ringing);

    let _creds = SipCredentials {
        username: "1001".into(),
        password: "pw".into(),
        domain: "pbx.example.com".into(),
        registrar: None,
        transport: "udp".into(),
        port: 5060,
        auth_username: None,
        display_name: "Alice".into(),
    };
    assert_eq!(AudioCodec::Pcmu.payload_type(), 0);

    let err = MobileError::CallFailed("the transfer failed (SIP 486)".into());
    assert!(err.to_string().contains("486"));
}
