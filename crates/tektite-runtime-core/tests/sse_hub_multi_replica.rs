#![cfg(feature = "web")]

#[test]
fn sse_hub_multi_replica_redis_bridge_fanout_no_echo_no_leak() {
    tektite_runtime_core::app_platform_core::verify_multi_replica_redis_bridge_e2e();
}
