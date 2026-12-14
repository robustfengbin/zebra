//! Oracle for shielded pool freezes (#12826) and the NU8 transaction rules that
//! sit next to them.
//!
//! The block verifier reuses the mempool's verification of a transaction for a
//! block in the same `VerificationRulesEpoch`. That is sound only if no rule
//! that the reuse skips changes inside an epoch (see the "Correctness" section of
//! `zebra_consensus::transaction::epoch`). This oracle builds the epoch that
//! contains a fuzzed height, with fuzzed freeze heights near it, and checks that
//! inside the epoch the network upgrade, every pool's freeze state, the
//! temporary Orchard disabling soft fork, and the freeze verdict for a fuzzed
//! transaction all stay the same.
//!
//! If the input also holds a transaction, it checks that:
//! - a pool's freeze rejects a transaction that uses the pool, from the freeze
//!   height on;
//! - the ZIP 219 Sapling checks don't reject anything before NU8;
//! - for a V7 transaction, the transparent value pool delta check fails when a
//!   spent coin is missing, and flips to a mismatch when a matching spent coin
//!   changes by one zatoshi;
//! - the ZIP 317 conventional fee covers the grace actions, unpaid actions don't
//!   increase with the fee, and paying the conventional fee leaves none unpaid.

use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::sync::Arc;

use zebra_chain::amount::Amount;
use zebra_chain::block::Height;
use zebra_chain::parameters::{Network, NetworkUpgrade, ShieldedPoolFreezes};
use zebra_chain::serialization::ZcashDeserialize;
use zebra_chain::shielded_pool::ShieldedPool;
use zebra_chain::transaction::{zip317, Transaction, TxVersion, UnminedTx};
use zebra_chain::transparent::{self, PqFormat, PqLock, PqScheme, Utxo, PQ_COIN_LEGACY_SCRIPT};
use zebra_consensus::error::TransactionError;
use zebra_consensus::transaction::check;
use zebra_consensus::transaction::epoch::VerificationRulesEpoch;

/// The number of control bytes before the optional transaction.
pub const HEADER_LEN: usize = 8;

/// How far from the fuzzed height the oracle probes the epoch, in blocks.
const PROBE_RADIUS: u32 = 64;

/// What the oracle did with an input, for tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The input was too short.
    TooShort,
    /// The epoch checks passed, and the rest of the input isn't a transaction.
    EpochChecked,
    /// The epoch and transaction checks passed.
    TransactionChecked,
}

/// Runs every check on `data`. Panics if a check fails.
///
/// Layout:
/// - `data[0]`: bit 0 picks Mainnet or the default Testnet; bits 1-3 enable the Sapling,
///   Orchard and Ironwood freezes.
/// - `data[1..4]`: each pool's freeze height, as a signed offset from the fuzzed height.
/// - `data[4]`: which activation height the fuzzed height is near.
/// - `data[5..7]`: the fuzzed height's signed offset from that activation height.
/// - `data[7]`: unused, so that the transaction starts at a fixed offset.
/// - `data[8..]`: an optional serialized transaction.
pub fn check_freeze_and_rules(data: &[u8]) -> Outcome {
    if data.len() < HEADER_LEN {
        return Outcome::TooShort;
    }

    let network = if data[0] & 1 == 0 {
        Network::Mainnet
    } else {
        Network::new_default_testnet()
    };

    // Fuzz heights near the activation heights, where epochs start and end.
    let mut anchors: Vec<u32> = network.activation_list().keys().map(|h| h.0).collect();
    anchors.extend(
        network
            .temporary_orchard_disabling_soft_fork_height()
            .map(|h| h.0),
    );
    let anchor = anchors[usize::from(data[4]) % anchors.len()];
    let offset = i32::from(i16::from_le_bytes([data[5], data[6]]));
    let height = Height(anchor.saturating_add_signed(offset).max(1));

    let mut freezes = ShieldedPoolFreezes::builtin(&network);
    for (index, pool) in ShieldedPool::ALL.into_iter().enumerate() {
        if data[0] & (2 << index) != 0 {
            let freeze_offset = i32::from(data[1 + index] as i8);
            let freeze_height = Height(height.0.saturating_add_signed(freeze_offset).max(1));
            freezes = freezes.with_configured_height(pool, freeze_height);
        }
    }

    let tx = Transaction::zcash_deserialize(Cursor::new(&data[HEADER_LEN..])).ok();

    check_epoch(&network, &freezes, height, tx.as_ref());

    let Some(tx) = tx else {
        return Outcome::EpochChecked;
    };

    check_freeze_rejection(&tx, &freezes);
    check_zip219_activation(&tx);
    check_transparent_delta(&tx);
    check_zip317(&tx);

    Outcome::TransactionChecked
}

/// Checks that nothing the mempool reuse skips changes inside the epoch containing `height`.
fn check_epoch(
    network: &Network,
    freezes: &ShieldedPoolFreezes,
    height: Height,
    tx: Option<&Transaction>,
) {
    let epoch = VerificationRulesEpoch::containing(network, freezes, height);
    assert!(epoch.contains(height), "an epoch contains its height");

    let network_upgrade = NetworkUpgrade::current(network, height);
    assert_eq!(epoch.network_upgrade(), network_upgrade);

    let soft_fork = network.temporary_orchard_disabling_soft_fork_active(height);
    let frozen: Vec<bool> = ShieldedPool::ALL
        .into_iter()
        .map(|pool| freezes.is_frozen(pool, height))
        .collect();
    let verdict = tx.map(|tx| {
        freezes
            .frozen_pool_used_by(tx, height)
            .map(|(pool, _)| pool)
    });

    // Probe a window around the height, and both sides of every freeze height, which are the
    // boundaries an epoch must not straddle.
    let low = height.0.saturating_sub(PROBE_RADIUS).max(1);
    let high = height.0.saturating_add(PROBE_RADIUS);
    let probes = (low..=high).chain(
        freezes
            .heights()
            .flat_map(|freeze| [freeze.0.saturating_sub(1), freeze.0]),
    );

    for probe in probes.map(Height).filter(|probe| epoch.contains(*probe)) {
        assert_eq!(
            NetworkUpgrade::current(network, probe),
            network_upgrade,
            "the network upgrade changes inside the epoch of {height:?}, at {probe:?}",
        );
        assert_eq!(
            network.temporary_orchard_disabling_soft_fork_active(probe),
            soft_fork,
            "the Orchard disabling soft fork changes inside the epoch of {height:?}, at {probe:?}",
        );
        for (pool, was_frozen) in ShieldedPool::ALL.into_iter().zip(&frozen) {
            assert_eq!(
                freezes.is_frozen(pool, probe),
                *was_frozen,
                "the {pool:?} freeze changes inside the epoch of {height:?}, at {probe:?}",
            );
        }
        if let (Some(tx), Some(verdict)) = (tx, verdict) {
            assert_eq!(
                freezes.frozen_pool_used_by(tx, probe).map(|(pool, _)| pool),
                verdict,
                "the freeze verdict changes inside the epoch of {height:?}, at {probe:?}",
            );
        }
    }
}

/// Checks that each frozen pool rejects a transaction that uses it, from its freeze height on.
fn check_freeze_rejection(tx: &Transaction, freezes: &ShieldedPoolFreezes) {
    for pool in ShieldedPool::ALL {
        let Some(freeze) = freezes.get(pool) else {
            continue;
        };
        if tx.uses_shielded_pool(pool) {
            for at in [freeze.height, Height(freeze.height.0.saturating_add(1))] {
                assert!(
                    freezes.frozen_pool_used_by(tx, at).is_some(),
                    "a transaction that uses {pool:?} passes its freeze at {at:?}",
                );
            }
        }
        if tx.tx_version() == TxVersion::V7 {
            let has_bundle = match pool {
                ShieldedPool::Sapling => tx.has_sapling_shielded_data(),
                ShieldedPool::Orchard => tx.has_orchard_shielded_data(),
                ShieldedPool::Ironwood => tx.has_ironwood_shielded_data(),
            };
            if has_bundle {
                assert!(
                    tx.uses_shielded_pool(pool),
                    "a V7 transaction with a {pool:?} bundle uses {pool:?}",
                );
            }
        }
    }
}

/// Checks that the ZIP 219 Sapling rules don't reject anything before NU8.
fn check_zip219_activation(tx: &Transaction) {
    for network_upgrade in [NetworkUpgrade::Nu6_1, NetworkUpgrade::Nu7] {
        assert!(check::sapling_value_balance_non_negative(tx, network_upgrade).is_ok());
        assert!(check::coinbase_sapling_outputs_empty(tx, network_upgrade).is_ok());
    }
    let _ = check::sapling_value_balance_non_negative(tx, NetworkUpgrade::Nu8);
    let _ = check::coinbase_sapling_outputs_empty(tx, NetworkUpgrade::Nu8);
}

/// Checks the V7 transparent value pool delta check against synthetic spent coins.
fn check_transparent_delta(tx: &Transaction) {
    if tx.tx_version() != TxVersion::V7 {
        return;
    }

    let spent: Vec<transparent::OutPoint> = tx.spent_outpoints().collect();
    if spent.is_empty() {
        return;
    }
    assert_eq!(
        check::transparent_delta_matches_spent_coins(tx, &HashMap::new()),
        Err(TransactionError::TransparentInputNotFound),
        "a missing spent coin must be reported as missing",
    );

    // Give every spent coin the same value, so that a stated delta that matches is a
    // multiple of it.
    let pq_spent: HashSet<transparent::OutPoint> = tx.pq_spent_outpoints().collect();
    let mut utxos = HashMap::new();
    for outpoint in &spent {
        let (lock_script, pq_lock) = if pq_spent.contains(outpoint) {
            (
                transparent::Script::new(&PQ_COIN_LEGACY_SCRIPT),
                Some(Box::new(PqLock {
                    format: PqFormat::ZERO,
                    scheme: PqScheme::BONSAI,
                    commitment: [0xaa; transparent::PQ_COMMITMENT_LEN],
                })),
            )
        } else {
            (transparent::Script::new(&[0x51]), None)
        };
        utxos.insert(
            *outpoint,
            Utxo {
                output: transparent::Output {
                    value: Amount::try_from(10_000_u64).expect("valid amount"),
                    lock_script,
                },
                height: Height(1),
                from_coinbase: false,
                pq_lock,
            },
        );
    }

    // If the stated delta matches, changing one coin that the transaction spends once must
    // break the match.
    let spent_once = utxos.len() == spent.len();
    if spent_once && check::transparent_delta_matches_spent_coins(tx, &utxos).is_ok() {
        let coin = utxos.get_mut(&spent[0]).expect("the coin was inserted");
        coin.output.value = Amount::try_from(10_001_u64).expect("valid amount");
        assert_eq!(
            check::transparent_delta_matches_spent_coins(tx, &utxos),
            Err(TransactionError::SpentValueDeltaMismatch),
            "changing a spent coin by one zatoshi must break a matching delta",
        );
    }
}

/// Checks that the ZIP 317 fee functions agree with each other.
fn check_zip317(tx: &Transaction) {
    let fee = zip317::conventional_fee(tx);
    assert!(fee.zatoshis() >= (2 * zip317::MARGINAL_FEE) as i64);

    let unmined = UnminedTx::from(Arc::new(tx.clone()));
    let at_zero = zip317::unpaid_actions(&unmined, Amount::zero());
    let at_one_action = zip317::unpaid_actions(
        &unmined,
        Amount::try_from(zip317::MARGINAL_FEE).expect("valid amount"),
    );
    let at_fee = zip317::unpaid_actions(&unmined, fee);

    assert!(
        at_zero >= 2,
        "a free transaction has at least the grace actions unpaid"
    );
    assert!(at_zero >= at_one_action && at_one_action >= at_fee);
    assert_eq!(
        at_fee, 0,
        "paying the conventional fee leaves no unpaid actions"
    );
}

/// Prefixes `tx_bytes` with a header for each network, freeze mask and anchor, for seeds.
pub fn seed_inputs(tx_bytes: &[u8], index: usize) -> Vec<u8> {
    let mut input = vec![
        // Testnet on odd seeds, and a different freeze mask for each seed.
        (index as u8 & 1) | ((index as u8 % 7 + 1) << 1),
        // Freezes just below, at, and just above the fuzzed height.
        0xff,
        0x00,
        0x01,
        index as u8,
        0x00,
        0x00,
        0x00,
    ];
    input.extend_from_slice(tx_bytes);
    input
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::bundle::{BundleVersion, Flags};
    use zcash_protocol::value::ZatBalance;
    use zebra_chain::serialization::ZcashSerialize;
    use zebra_chain::transaction::arbitrary::{fake_orchard_bundle, fake_v6_transaction};

    #[test]
    fn freeze_errors_keep_their_misbehavior_scores() {
        // A node that hasn't adopted a freeze relays transactions that break it honestly.
        for pool in ShieldedPool::ALL {
            assert_eq!(
                TransactionError::FrozenShieldedPool {
                    pool,
                    freeze_height: Height(1),
                }
                .mempool_misbehavior_score(),
                0
            );
        }
        assert_eq!(
            TransactionError::SpentValueDeltaMismatch.mempool_misbehavior_score(),
            100
        );
    }

    #[test]
    fn checks_epochs_near_every_activation_height_on_both_networks() {
        for network_bit in [0u8, 1] {
            for anchor in 0..32u8 {
                for offset in [-2i16, -1, 0, 1, 2] {
                    let [lo, hi] = offset.to_le_bytes();
                    let input = [network_bit | 0b1110, 0xff, 0x00, 0x01, anchor, lo, hi, 0];
                    assert_eq!(check_freeze_and_rules(&input), Outcome::EpochChecked);
                }
            }
        }
    }

    #[test]
    fn checks_a_shielded_transaction_against_every_freeze_mask() {
        let orchard = fake_orchard_bundle(
            Flags::from_byte(0b011, BundleVersion::orchard_v3()).unwrap(),
            ZatBalance::from_i64(0).unwrap(),
            2,
            1,
            BundleVersion::orchard_v3(),
        );
        let ironwood = fake_orchard_bundle(
            Flags::from_byte(0b111, BundleVersion::ironwood_v3()).unwrap(),
            ZatBalance::from_i64(0).unwrap(),
            2,
            2,
            BundleVersion::ironwood_v3(),
        );
        let tx = fake_v6_transaction(NetworkUpgrade::Nu6_3, Some(orchard), Some(ironwood));
        let tx_bytes = tx.zcash_serialize_to_vec().unwrap();

        for index in 0..16 {
            assert_eq!(
                check_freeze_and_rules(&seed_inputs(&tx_bytes, index)),
                Outcome::TransactionChecked
            );
        }
    }

    #[test]
    fn short_input_is_ignored() {
        assert_eq!(check_freeze_and_rules(&[]), Outcome::TooShort);
        assert_eq!(check_freeze_and_rules(&[0; 7]), Outcome::TooShort);
    }
}
