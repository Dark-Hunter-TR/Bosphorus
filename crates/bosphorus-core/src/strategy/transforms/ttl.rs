use crate::strategy::model::TtlPolicy;

/// Resolve a fake-packet TTL from the policy and (for `AutoHeuristic`) the
/// hop count learned from the SYN-ACK.
pub fn resolve_ttl(policy: &TtlPolicy, hops_to_server: Option<u8>) -> Option<u8> {
    match *policy {
        TtlPolicy::UserFixed(v) => Some(v.max(1)),
        // Floor at 2 (TTL=1 dies at the home router and never reaches an ISP DPI)
        // and stay strictly below `hops_to_server` so the fake never reaches the
        // real server.
        TtlPolicy::Discovered(v) => Some(match hops_to_server {
            Some(srv) if srv <= 2 => 1,
            Some(srv) => v.max(2).min(srv - 1),
            None => v.max(2),
        }),
        TtlPolicy::AutoHeuristic { delta, min, max } => {
            let Some(hops) = hops_to_server else {
                // SYN-ACK hop count unavailable (e.g. >32 hops or missed); fall
                // back to a safe mid-range TTL instead of dropping all TTL trials.
                return Some(5u8.clamp(min, max).max(2));
            };
            if hops <= 2 {
                return Some(1);
            }
            let raw = hops.saturating_sub(delta).clamp(min, max);
            Some(raw.min(hops - 1).max(2))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_fixed_ignores_hops() {
        assert_eq!(resolve_ttl(&TtlPolicy::UserFixed(5), None), Some(5));
        assert_eq!(resolve_ttl(&TtlPolicy::UserFixed(9), Some(20)), Some(9));
    }

    #[test]
    fn auto_heuristic_falls_back_when_hops_unknown_and_clamps_below_server() {
        let p = TtlPolicy::AutoHeuristic {
            delta: 4,
            min: 3,
            max: 10,
        };
        assert_eq!(resolve_ttl(&p, None), Some(5));
        assert_eq!(resolve_ttl(&p, Some(11)), Some(7)); // 11 - 4
        assert_eq!(resolve_ttl(&p, Some(5)), Some(3)); // 1 -> clamp up to min
        assert_eq!(resolve_ttl(&p, Some(30)), Some(10)); // 26 -> clamp down to max
        assert_eq!(resolve_ttl(&p, Some(3)), Some(2)); // strictly < 3
        assert_eq!(resolve_ttl(&p, Some(2)), Some(1)); // strictly < 2
    }

    #[test]
    fn discovered_ignores_hops_unless_it_would_reach_server() {
        assert_eq!(resolve_ttl(&TtlPolicy::Discovered(2), None), Some(2));
        assert_eq!(resolve_ttl(&TtlPolicy::Discovered(2), Some(30)), Some(2));
        assert_eq!(resolve_ttl(&TtlPolicy::Discovered(12), Some(8)), Some(7));
    }

    #[test]
    fn discovered_floors_at_two_so_home_router_is_cleared() {
        assert_eq!(resolve_ttl(&TtlPolicy::Discovered(0), None), Some(2));
        assert_eq!(resolve_ttl(&TtlPolicy::Discovered(1), None), Some(2));
    }
}
