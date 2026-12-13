//! Backend selection.
//!
//! Selection considers only backends that are actively healthy and whose circuit admits traffic,
//! and skips backends a retry has already tried. All policies are lock-free: round robin uses an
//! atomic sequence, weighted round robin maps that sequence over the healthy members' weights,
//! least connections compares in-flight counts scaled by weight, and power of two choices samples
//! two members at random and takes the less loaded one.

use std::sync::atomic::Ordering;

use smallvec::SmallVec;

use crate::{breaker::Ticket, config::Policy, runtime::Pool};

pub(crate) struct Selection {
    pub index: usize,
    pub ticket: Ticket,
}

type Candidates = SmallVec<[usize; 16]>;

impl Pool {
    /// Picks a backend and obtains its breaker admission. Returns `None` when no untried backend
    /// can take the request.
    pub fn select(&self, tried: &[usize], now_ms: u64) -> Option<Selection> {
        let mut refused: SmallVec<[usize; 4]> = SmallVec::new();
        for _ in 0..self.members.len() {
            let candidates: Candidates = self
                .members
                .iter()
                .enumerate()
                .filter(|(index, member)| {
                    !tried.contains(index)
                        && !refused.contains(index)
                        && member.backend.is_available(now_ms, &self.settings)
                })
                .map(|(index, _)| index)
                .collect();
            if candidates.is_empty() {
                return None;
            }
            let index = self.pick(&candidates);
            match self.members[index]
                .backend
                .breaker
                .admit(now_ms, &self.settings.breaker)
            {
                Some(ticket) => return Some(Selection { index, ticket }),
                // Lost a race for the last half-open probe slot; choose among the rest.
                None => refused.push(index),
            }
        }
        None
    }

    fn pick(&self, candidates: &[usize]) -> usize {
        if candidates.len() == 1 {
            return candidates[0];
        }
        let sequence = || self.state.next.fetch_add(1, Ordering::Relaxed);
        match self.settings.policy {
            Policy::RoundRobin => candidates[sequence() % candidates.len()],
            Policy::WeightedRoundRobin => {
                let total: u64 = candidates
                    .iter()
                    .map(|&index| u64::from(self.members[index].weight))
                    .sum();
                let mut slot = (sequence() as u64) % total;
                for &index in candidates {
                    let weight = u64::from(self.members[index].weight);
                    if slot < weight {
                        return index;
                    }
                    slot -= weight;
                }
                unreachable!("slot is below the total weight")
            }
            Policy::LeastConnections => {
                // Start the scan at a rotating offset so ties (common at low load) are spread
                // round robin instead of always landing on the first member.
                let start = sequence() % candidates.len();
                let mut best = candidates[start];
                for offset in 1..candidates.len() {
                    let index = candidates[(start + offset) % candidates.len()];
                    if self.less_loaded(index, best) {
                        best = index;
                    }
                }
                best
            }
            Policy::PowerOfTwoChoices => {
                let first = fastrand::usize(..candidates.len());
                let mut second = fastrand::usize(..candidates.len() - 1);
                if second >= first {
                    second += 1;
                }
                let (a, b) = (candidates[first], candidates[second]);
                if self.less_loaded(b, a) { b } else { a }
            }
        }
    }

    /// `active_a / weight_a < active_b / weight_b`, without division.
    fn less_loaded(&self, a: usize, b: usize) -> bool {
        let load = |index: usize| {
            let member = &self.members[index];
            member.backend.active.load(Ordering::Relaxed) as u128
        };
        load(a) * u128::from(self.members[b].weight) < load(b) * u128::from(self.members[a].weight)
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use super::*;
    use crate::{
        client::build_client,
        config::{Config, HealthSettings},
        runtime::{Backend, Member, PoolState},
    };

    fn pool(policy: &str, weights: &[u32]) -> Pool {
        let backends: Vec<String> = weights
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{{ url = 'http://b{i}:80', weight = {w} }}"))
            .collect();
        let text = format!(
            "listen = 'x'\nload_balancing = '{policy}'\npassive_failure_threshold = 1\n[[pools]]\nname = 'p'\nbackends = [{}]\n",
            backends.join(", ")
        );
        let resolved = Config::from_toml_str(&text).unwrap().resolve().unwrap();
        let spec = &resolved.pools[0];
        Pool {
            name: "p".into(),
            members: spec
                .backends
                .iter()
                .map(|b| Member {
                    backend: Arc::new(Backend::new(b)),
                    weight: b.weight,
                })
                .collect(),
            settings: spec.settings.clone(),
            client: build_client(&spec.settings.transport, false).unwrap(),
            state: Arc::new(PoolState::default()),
            limiter: None,
        }
    }

    fn mark_down(pool: &Pool, index: usize) {
        let settings = HealthSettings {
            unhealthy_threshold: 1,
            ..pool.settings.health.clone()
        };
        pool.members[index].backend.health.record(true, &settings);
        pool.members[index].backend.health.record(false, &settings);
    }

    fn picks(pool: &Pool, n: usize) -> Vec<usize> {
        (0..n).map(|_| pool.select(&[], 0).unwrap().index).collect()
    }

    #[tokio::test]
    async fn round_robin_cycles_and_skips_unhealthy_backends() {
        let pool = pool("round_robin", &[1, 1, 1]);
        mark_down(&pool, 1);
        assert_eq!(picks(&pool, 6), vec![0, 2, 0, 2, 0, 2]);
        mark_down(&pool, 0);
        mark_down(&pool, 2);
        assert!(pool.select(&[], 0).is_none());
    }

    #[tokio::test]
    async fn weighted_round_robin_is_exact_over_a_cycle() {
        let pool = pool("weighted_round_robin", &[3, 1, 2]);
        assert_eq!(picks(&pool, 6), vec![0, 0, 0, 1, 2, 2]);
        mark_down(&pool, 0);
        pool.state.next.store(0, Ordering::Relaxed);
        assert_eq!(picks(&pool, 3), vec![1, 2, 2]);
    }

    #[tokio::test]
    async fn least_connections_prefers_the_lowest_weighted_load() {
        let pool = pool("least_connections", &[1, 1, 2]);
        pool.members[0].backend.active.store(5, Ordering::Relaxed);
        pool.members[1].backend.active.store(2, Ordering::Relaxed);
        pool.members[2].backend.active.store(3, Ordering::Relaxed); // 1.5 per weight
        assert_eq!(pool.select(&[], 0).unwrap().index, 2);
        mark_down(&pool, 2);
        assert_eq!(pool.select(&[], 0).unwrap().index, 1);
    }

    #[tokio::test]
    async fn least_connections_spreads_ties() {
        let pool = pool("least_connections", &[1, 1, 1]);
        let mut seen = picks(&pool, 30);
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, vec![0, 1, 2], "idle backends share traffic");
    }

    #[tokio::test]
    async fn power_of_two_choices_never_picks_the_most_loaded_of_three() {
        let pool = pool("power_of_two_choices", &[1, 1, 1]);
        pool.members[0].backend.active.store(100, Ordering::Relaxed);
        for _ in 0..200 {
            assert_ne!(pool.select(&[], 0).unwrap().index, 0);
        }
    }

    #[tokio::test]
    async fn retries_skip_backends_already_tried() {
        let pool = pool("round_robin", &[1, 1]);
        for _ in 0..10 {
            assert_eq!(pool.select(&[0], 0).unwrap().index, 1);
        }
        assert!(pool.select(&[0, 1], 0).is_none());
    }

    #[tokio::test]
    async fn open_circuits_are_skipped_until_cooldown() {
        let pool = pool("round_robin", &[1, 1]);
        let selection = pool.select(&[0, 1][1..], 0).unwrap();
        assert_eq!(selection.index, 0);
        pool.members[0]
            .backend
            .breaker
            .on_failure(selection.ticket, &pool.settings.breaker, 0);
        assert_eq!(picks(&pool, 4), vec![1, 1, 1, 1]);
        let later = pool.settings.breaker.cooldown.as_millis() as u64;
        let probe = pool.select(&[1], later).expect("half-open probe");
        assert_eq!(probe.index, 0);
        assert!(probe.ticket.is_probe());
        assert!(
            pool.select(&[1], later).is_none(),
            "only one probe while half-open"
        );
        let _ = Duration::ZERO;
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]

            #[test]
            fn weighted_selection_matches_weights_exactly(
                weights in proptest::collection::vec(1u32..6, 1..6),
                down in proptest::collection::vec(any::<bool>(), 6),
            ) {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                let _guard = runtime.enter();
                let pool = pool("weighted_round_robin", &weights);
                let mut healthy_total = 0u32;
                for (index, &weight) in weights.iter().enumerate() {
                    if down[index] && index != 0 {
                        mark_down(&pool, index);
                    } else {
                        healthy_total += weight;
                    }
                }
                let mut counts = vec![0u32; weights.len()];
                for _ in 0..healthy_total * 3 {
                    counts[pool.select(&[], 0).unwrap().index] += 1;
                }
                for (index, &weight) in weights.iter().enumerate() {
                    let expected = if down[index] && index != 0 { 0 } else { weight * 3 };
                    prop_assert_eq!(counts[index], expected);
                }
            }

            #[test]
            fn selection_only_returns_available_untried_members(
                policy in prop_oneof![
                    Just("round_robin"), Just("weighted_round_robin"),
                    Just("least_connections"), Just("power_of_two_choices")
                ],
                weights in proptest::collection::vec(1u32..4, 1..8),
                down in proptest::collection::vec(any::<bool>(), 8),
                tried in proptest::collection::vec(0usize..8, 0..4),
                loads in proptest::collection::vec(0usize..10, 8),
            ) {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                let _guard = runtime.enter();
                let pool = pool(policy, &weights);
                for index in 0..weights.len() {
                    pool.members[index].backend.active.store(loads[index], Ordering::Relaxed);
                    if down[index] {
                        mark_down(&pool, index);
                    }
                }
                let eligible: Vec<usize> = (0..weights.len())
                    .filter(|i| !down[*i] && !tried.contains(i))
                    .collect();
                for _ in 0..20 {
                    match pool.select(&tried, 0) {
                        Some(selection) => prop_assert!(eligible.contains(&selection.index)),
                        None => prop_assert!(eligible.is_empty()),
                    }
                }
            }
        }
    }
}
