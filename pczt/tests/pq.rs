//! PCZTs with post-quantum transparent inputs and outputs.

use std::convert::Infallible;

use ::transparent::{
    address::TransparentAddress,
    builder::{
        NoPqKeys, PqInputInfo, PqSigner, PqSigningOutcome, PqSigningRequest, TransparentSigningSet,
    },
    bundle::{
        OutPoint, TxOut,
        pq::{self, bonsai, verification::BonsaiSignatureChecker},
    },
    pczt::SpendFinalizerError,
    sighash::{SighashPolicy, SighashType, TransparentSigningContext},
};
use pczt::{
    EncodingError, EncodingVersion, ExtractError, Pczt,
    roles::{
        combiner::{self, Combiner},
        creator::Creator,
        io_finalizer::IoFinalizer,
        prover::Prover,
        signer::{self, PqError, Signer},
        spend_finalizer::{self, SpendFinalizer},
        tx_extractor::{self, TransactionExtractor},
        updater::Updater,
    },
    v1, v2,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_primitives::transaction::{
    Transaction, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding, PcztResult},
    fees::zip317,
    sighash::{V7SighashData, V7SignatureContext},
    zip248::BundleType,
};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_script::script;

const NU8_HEIGHT: BlockHeight = BlockHeight::from_u32(12);
/// A PQ coin and where it was created.
type PqCoin = (OutPoint, pq::Output<Zatoshis>);

/// The value of each PQ coin, large enough to cover the fee of spending it.
const PQ_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000_000);
/// The value of the legacy coin in mixed transactions.
const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
/// The value of the Ironwood output in mixed transactions.
const IRONWOOD_VALUE: Zatoshis = Zatoshis::const_from_u64(50_000);

fn test_network() -> LocalNetwork {
    let height = |h| Some(BlockHeight::from_u32(h));
    LocalNetwork {
        overwinter: height(1),
        sapling: height(2),
        blossom: height(3),
        heartwood: height(4),
        canopy: height(5),
        nu5: height(6),
        nu6: height(7),
        nu6_1: height(8),
        nu6_2: height(9),
        nu6_3: height(10),
        nu7: height(11),
        nu8: Some(NU8_HEIGHT),
        #[cfg(zcash_unstable = "nutachyon")]
        nu_tachyon: None,
        zsa: None,
        orchard_mode: zcash_protocol::consensus::OrchardMode::Normal,
    }
}

/// A signer that holds keys, and refuses the requests it has no key for.
struct Keys(Vec<bonsai::SigningKey>);

impl Keys {
    fn new(seeds: &[u8]) -> Self {
        Self(
            seeds
                .iter()
                .map(|seed| {
                    bonsai::SigningKey::from_seed(
                        bonsai::KeyMode::Regular,
                        &bonsai::SigningSecret::from_bytes([*seed; bonsai::SECRET_BYTES]),
                        &[*seed; bonsai::PUBLIC_SEED_BYTES],
                    )
                })
                .collect(),
        )
    }

    fn public_key(&self, index: usize) -> bonsai::PublicKey {
        self.0[index].public_key()
    }

    /// The coin worth `value` that the key at `index` can spend.
    fn coin(&self, index: usize, value: Zatoshis) -> pq::Output<Zatoshis> {
        pq::Output::new(
            value,
            pq::Scheme::BONSAI,
            pq::Commitment::from_body(&self.public_key(index).single_key_body()),
        )
    }

    fn spend(&self, index: usize, outpoint: OutPoint) -> PqInputInfo<Zatoshis> {
        PqInputInfo::from_parts(
            outpoint,
            self.coin(index, PQ_VALUE),
            script::Code(self.public_key(index).single_key_body().to_vec()),
        )
        .unwrap()
    }
}

impl PqSigner for Keys {
    type Error = Infallible;

    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        let mut signatures = vec![];
        for (position, request) in requests.iter().enumerate() {
            match self
                .0
                .iter()
                .find(|key| key.public_key() == *request.public_key())
            {
                Some(key) => signatures.push(key.sign(request.signature_digest())),
                None => return Ok(PqSigningOutcome::MissingKey(position)),
            }
        }
        Ok(PqSigningOutcome::Signed(signatures))
    }
}

/// A signer that answers every call with the given signatures.
struct Canned(Vec<bonsai::Signature>);

impl PqSigner for Canned {
    type Error = Infallible;

    fn sign(&self, _: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        Ok(PqSigningOutcome::Signed(self.0.clone()))
    }
}

fn outpoint(n: u8) -> OutPoint {
    OutPoint::new([n; 32], u32::from(n))
}

fn builder() -> Builder<LocalNetwork, ()> {
    let mut builder = Builder::new(
        test_network(),
        NU8_HEIGHT,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    builder
}

/// Builds an I/O-finalized PCZT, after a trip through its encoding.
fn pczt(builder: Builder<LocalNetwork, ()>) -> Pczt {
    let PcztResult { pczt_parts, .. } = builder
        .build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard())
        .unwrap();
    let pczt = IoFinalizer::new(Creator::build_from_parts(pczt_parts).unwrap())
        .finalize_io(UnwrapErr(SysRng))
        .unwrap();
    round_trip(pczt)
}

/// Checks that the PCZT takes the PQ encoding, and returns it as decoded from it.
fn round_trip(pczt: Pczt) -> Pczt {
    assert!(matches!(
        v1::Pczt::try_from(pczt.clone()),
        Err(EncodingError::RequiresPq)
    ));
    assert!(matches!(
        v2::Pczt::try_from(pczt.clone()),
        Err(EncodingError::RequiresPq)
    ));
    let (version, encoded) = pczt.serialize_with_version().unwrap();
    assert_eq!(version, EncodingVersion::Pq);
    let decoded = Pczt::parse(&encoded).unwrap();
    assert_eq!(decoded.clone().serialize().unwrap(), encoded);
    decoded
}

fn sign(pczt: Pczt, keys: &Keys) -> Pczt {
    let mut signer = Signer::new(pczt).unwrap();
    signer.sign_pq(keys).unwrap();
    round_trip(signer.finish())
}

fn extract(pczt: Pczt) -> Transaction {
    let pczt = SpendFinalizer::new(pczt).finalize_spends().unwrap();
    let tx = TransactionExtractor::new(pczt)
        .extract(UnwrapErr(SysRng))
        .unwrap();
    // The transaction has to survive its own encoding and follow the v7 rules.
    let mut bytes = vec![];
    tx.write(&mut bytes).unwrap();
    let decoded = Transaction::read(&bytes[..], BranchId::Nu8).unwrap();
    decoded.check_v7_consensus_rules().unwrap();
    assert_eq!(decoded.txid(), tx.txid());
    tx
}

/// Checks every PQ input of `tx` as a node does, from the coins it spends.
fn assert_pq_spends_valid(
    tx: &Transaction,
    legacy: Vec<(OutPoint, TxOut<Zatoshis>)>,
    coins: Vec<PqCoin>,
) {
    let inputs = tx.transparent_bundle().unwrap().pq_inputs();
    assert_eq!(inputs.len(), coins.len());
    let sighashes = V7SighashData::from_transaction(
        tx,
        &(),
        &TransparentSigningContext::new(legacy, coins.clone()),
    )
    .unwrap();
    for (index, (input, (outpoint, coin))) in inputs.iter().zip(coins).enumerate() {
        assert_eq!(input.prevout(), &outpoint);
        let digest = *sighashes
            .signature_hash(&V7SignatureContext::Pq { index })
            .unwrap()
            .as_ref();
        coin.verify_spend(
            input.script_sig(),
            &BonsaiSignatureChecker::new(digest, tx.lock_time(), u32::MAX),
        )
        .unwrap();
    }
}

/// A builder that spends a PQ coin of each of `keys` into one PQ output, at the exact fee.
/// Also returns the coins.
fn spend_to_self(keys: &Keys) -> (Builder<LocalNetwork, ()>, Vec<PqCoin>) {
    let coins: Vec<PqCoin> = (0u8..)
        .zip(0..keys.0.len())
        .map(|(n, index)| (outpoint(n + 1), keys.coin(index, PQ_VALUE)))
        .collect();
    let build = |value| {
        let mut builder = builder();
        for (index, (outpoint, _)) in coins.iter().enumerate() {
            builder.add_transparent_pq_input(keys.spend(index, outpoint.clone()));
        }
        builder.add_transparent_pq_output(keys.coin(0, value));
        builder
    };
    let fee = build(Zatoshis::ZERO)
        .get_fee(&zip317::FeeRule::standard())
        .unwrap();
    let total = coins
        .iter()
        .try_fold(Zatoshis::ZERO, |total, (_, coin)| total + coin.value())
        .unwrap();
    (build((total - fee).unwrap()), coins)
}

fn finalize_error(pczt: Pczt) -> SpendFinalizerError {
    match SpendFinalizer::new(pczt).finalize_spends() {
        Err(spend_finalizer::Error::TransparentFinalize(e)) => e,
        other => panic!("unexpected result {:?}", other.map(|_| ())),
    }
}

/// Builds the same transaction without a PCZT.
fn build_directly(
    builder: Builder<LocalNetwork, ()>,
    legacy: &TransparentSigningSet,
    signer: &impl PqSigner<Error = Infallible>,
) -> Transaction {
    let prover = LocalTxProver::bundled();
    builder
        .build(
            legacy,
            signer,
            &[],
            &[],
            UnwrapErr(SysRng),
            &prover,
            &prover,
            &zip317::FeeRule::standard(),
        )
        .unwrap()
        .transaction()
        .clone()
}

#[test]
fn legacy_to_pq() {
    let keys = Keys::new(&[7]);
    let secret_key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let mut legacy_keys = TransparentSigningSet::new();
    let public_key = legacy_keys.add_key(secret_key);
    let build = |value| {
        let mut builder = builder();
        builder
            .add_transparent_p2pkh_input(
                public_key,
                outpoint(1),
                TxOut::new(
                    LEGACY_VALUE,
                    TransparentAddress::from_pubkey(&public_key).script().into(),
                ),
            )
            .unwrap();
        builder.add_transparent_pq_output(keys.coin(0, value));
        builder
    };
    let fee = build(Zatoshis::ZERO)
        .get_fee(&zip317::FeeRule::standard())
        .unwrap();
    let value = (LEGACY_VALUE - fee).unwrap();

    let pczt = Updater::new(pczt(build(value)))
        .update_transparent_with(|mut updater| {
            updater.update_pq_output_with(0, |output| {
                output.set_user_address("the address".into());
                output.set_proprietary("field".into(), vec![1, 2, 3]);
                Ok(())
            })
        })
        .unwrap()
        .finish();
    let pczt = round_trip(pczt);
    assert!(pczt.has_data_in_pool(PoolType::TRANSPARENT));

    // The output's metadata survives the encoding and the following roles.
    let mut signer = Signer::new(pczt).unwrap();
    signer.sign_transparent(0, &secret_key).unwrap();
    let pczt = round_trip(signer.finish());
    Updater::new(pczt.clone())
        .update_transparent_with(|mut updater| {
            updater.update_pq_output_with(0, |output| {
                assert_eq!(output.txout(), &keys.coin(0, value));
                assert_eq!(output.user_address().unwrap(), "the address");
                assert_eq!(output.proprietary()["field"], [1, 2, 3]);
                Ok(())
            })
        })
        .unwrap();

    let tx = extract(pczt);
    assert_eq!(
        tx.transparent_bundle().unwrap().pq_outputs(),
        [keys.coin(0, value)]
    );
    // The transaction ID does not depend on the signatures.
    assert_eq!(
        tx.txid(),
        build_directly(build(value), &legacy_keys, &NoPqKeys).txid()
    );
}

#[test]
fn pq_to_pq() {
    let keys = Keys::new(&[7, 8]);
    let (builder, coins) = spend_to_self(&keys);
    let pczt = pczt(builder);

    let signer = Signer::new(pczt.clone()).unwrap();
    assert_ne!(
        signer.pq_sighash(0).unwrap(),
        signer.pq_sighash(1).unwrap(),
        "each PQ input has its own digest",
    );
    assert!(matches!(
        signer.pq_sighash(2),
        Err(signer::Error::InvalidIndex)
    ));

    let tx = extract(sign(pczt, &keys));
    assert_pq_spends_valid(&tx, vec![], coins);
    let (builder, _) = spend_to_self(&keys);
    let direct = build_directly(builder, &TransparentSigningSet::new(), &keys);
    assert_eq!(tx.txid(), direct.txid());
    // Bonsai signatures are deterministic, so the whole transactions are equal.
    let bytes = |tx: &Transaction| {
        let mut bytes = vec![];
        tx.write(&mut bytes).unwrap();
        bytes
    };
    assert_eq!(bytes(&tx), bytes(&direct));
}

#[test]
fn legacy_and_pq_to_ironwood_and_pq() {
    let keys = Keys::new(&[7]);
    let secret_key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let public_key = TransparentSigningSet::new().add_key(secret_key);
    let legacy_coin = TxOut::new(
        LEGACY_VALUE,
        TransparentAddress::from_pubkey(&public_key).script().into(),
    );
    let recipient = orchard::keys::FullViewingKey::from(
        &orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap(),
    )
    .address_at(0u32, orchard::keys::Scope::External);
    let build = |value| {
        let mut builder = builder();
        builder
            .add_transparent_p2pkh_input(public_key, outpoint(1), legacy_coin.clone())
            .unwrap();
        builder.add_transparent_pq_input(keys.spend(0, outpoint(2)));
        builder.add_transparent_pq_output(keys.coin(0, value));
        builder
            .add_ironwood_output::<Infallible>(None, recipient, IRONWOOD_VALUE, MemoBytes::empty())
            .unwrap();
        builder
    };
    let fee = build(Zatoshis::ZERO)
        .get_fee(&zip317::FeeRule::standard())
        .unwrap();
    let value = (((PQ_VALUE + LEGACY_VALUE).unwrap() - IRONWOOD_VALUE).unwrap() - fee).unwrap();

    let mut signer = Signer::new(pczt(build(value))).unwrap();
    signer.sign_transparent(0, &secret_key).unwrap();
    signer.sign_pq(&keys).unwrap();
    let proving_key =
        orchard::circuit::ProvingKey::build(orchard::circuit::OrchardCircuitVersion::PostNu6_3);
    let pczt = Prover::new(round_trip(signer.finish()))
        .create_ironwood_proof(UnwrapErr(SysRng), &proving_key)
        .unwrap()
        .finish();

    let tx = extract(round_trip(pczt));
    assert_pq_spends_valid(
        &tx,
        vec![(outpoint(1), legacy_coin)],
        vec![(outpoint(2), keys.coin(0, PQ_VALUE))],
    );
    assert_eq!(
        tx.value_pool_deltas().value_delta(BundleType::FEE),
        Some(-fee)
    );
}

#[test]
fn a_pczt_without_pq_data_keeps_its_encoding() {
    let secret_key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let public_key = TransparentSigningSet::new().add_key(secret_key);
    let address = TransparentAddress::from_pubkey(&public_key);
    let mut builder = builder();
    builder
        .add_transparent_p2pkh_input(
            public_key,
            outpoint(1),
            TxOut::new(LEGACY_VALUE, address.script().into()),
        )
        .unwrap();
    let fee = zip317::minimum_fee(&test_network(), NU8_HEIGHT);
    builder
        .add_transparent_output(&address, (LEGACY_VALUE - fee).unwrap())
        .unwrap();
    let PcztResult { pczt_parts, .. } = builder
        .build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard())
        .unwrap();
    let pczt = Creator::build_from_parts(pczt_parts).unwrap();
    let (version, encoded) = pczt.clone().serialize_with_version().unwrap();
    assert_eq!(version, EncodingVersion::V2);
    assert_eq!(encoded, v2::Pczt::try_from(pczt).unwrap().serialize());
}

#[test]
fn signing_needs_every_key() {
    let keys = Keys::new(&[7, 8]);
    let (builder, _) = spend_to_self(&keys);
    let pczt = pczt(builder);
    let mut signer = Signer::new(pczt.clone()).unwrap();
    assert!(matches!(
        signer.sign_pq(&Keys::new(&[7])),
        Err(PqError::MissingKey { index: 1 })
    ));
    assert_eq!(
        signer.finish().serialize().unwrap(),
        pczt.clone().serialize().unwrap(),
        "a failed call signs nothing",
    );
    assert!(matches!(
        finalize_error(pczt),
        SpendFinalizerError::MissingSignature
    ));
}

#[test]
fn finalizing_respects_the_sighash_policy() {
    let keys = Keys::new(&[7]);
    let (builder, _) = spend_to_self(&keys);
    let pczt = sign(pczt(builder), &keys);
    // PQ signatures are always `SIGHASH_ALL`.
    for policy in [
        SighashPolicy::EMPTY,
        SighashPolicy::EMPTY.permitting(SighashType::NONE),
    ] {
        assert!(matches!(
            SpendFinalizer::new(pczt.clone())
                .with_sighash_policy(policy)
                .finalize_spends(),
            Err(spend_finalizer::Error::TransparentFinalize(
                SpendFinalizerError::DisallowedSighashType(SighashType::ALL)
            ))
        ));
    }
}

#[test]
fn a_signed_pczt_needs_no_key() {
    let keys = Keys::new(&[7]);
    let (builder, _) = spend_to_self(&keys);
    let mut signer = Signer::new(sign(pczt(builder), &keys)).unwrap();
    signer.sign_pq(&NoPqKeys).unwrap();
}

#[test]
fn the_signer_checks_the_signatures() {
    let keys = Keys::new(&[7, 8]);
    let (builder, _) = spend_to_self(&keys);
    let pczt = pczt(builder);
    let mut signer = Signer::new(pczt.clone()).unwrap();
    let good = keys.0[0].sign(&signer.pq_sighash(0).unwrap());
    // The signature of input 0 does not sign input 1.
    let wrong = keys.0[1].sign(&signer.pq_sighash(0).unwrap());
    assert!(matches!(
        signer.sign_pq(&Canned(vec![good.clone(), wrong])),
        Err(PqError::InvalidSignature { index: 1 })
    ));
    assert_eq!(
        signer.finish().serialize().unwrap(),
        pczt.clone().serialize().unwrap(),
        "a failed call signs nothing",
    );
    assert!(matches!(
        Signer::new(pczt).unwrap().sign_pq(&Canned(vec![good])),
        Err(PqError::SignatureCountMismatch {
            expected: 2,
            actual: 1
        })
    ));
}

#[test]
fn extraction_checks_the_signatures() {
    let keys = Keys::new(&[7, 8]);
    let (builder, _) = spend_to_self(&keys);
    let pczt = pczt(builder);
    let signature = keys.0[1].sign(&Signer::new(pczt.clone()).unwrap().pq_sighash(1).unwrap());
    let mut encoded = sign(pczt, &keys).serialize().unwrap();
    let position = encoded
        .windows(signature.as_bytes().len())
        .position(|window| window == signature.as_bytes())
        .unwrap();
    encoded[position + 1000] ^= 1;

    let pczt = SpendFinalizer::new(Pczt::parse(&encoded).unwrap())
        .finalize_spends()
        .unwrap();
    assert!(matches!(
        TransactionExtractor::new(pczt).extract(UnwrapErr(SysRng)),
        Err(tx_extractor::Error::InvalidPqSignature { index: 1 })
    ));
}

#[test]
fn only_a_v7_transaction_has_pq_data() {
    /// The header, then the transaction version and the version group ID as varints.
    fn prefix(version: TxVersion) -> Vec<u8> {
        let mut bytes = vec![];
        for mut value in [version.header() & !(1 << 31), version.version_group_id()] {
            while value >= 0x80 {
                bytes.push(value as u8 | 0x80);
                value >>= 7;
            }
            bytes.push(value as u8);
        }
        bytes
    }

    const HEADER_LEN: usize = 8;
    let (builder, _) = spend_to_self(&Keys::new(&[7]));
    let encoded = pczt(builder).serialize().unwrap();
    let body = encoded[HEADER_LEN..]
        .strip_prefix(prefix(TxVersion::V7).as_slice())
        .unwrap();
    let altered = [&encoded[..HEADER_LEN], &prefix(TxVersion::V6), body].concat();
    assert!(matches!(
        Pczt::parse(&altered).unwrap().into_effects(),
        Err(ExtractError::PqNotSupported)
    ));
}

#[test]
fn combiner_merges_pq_data() {
    let keys = Keys::new(&[7]);
    let (builder, coins) = spend_to_self(&keys);
    let unsigned = pczt(builder);
    let signed = sign(unsigned.clone(), &keys);
    for pczts in [
        vec![unsigned.clone(), signed.clone()],
        vec![signed.clone(), unsigned.clone()],
    ] {
        let tx = extract(round_trip(Combiner::new(pczts).combine().unwrap()));
        assert_pq_spends_valid(&tx, vec![], coins.clone());
    }

    // A PCZT for a different coin is a different transaction.
    let (other, _) = spend_to_self(&Keys::new(&[8]));
    assert!(matches!(
        Combiner::new(vec![unsigned.clone(), pczt(other)]).combine(),
        Err(combiner::Error::DataMismatch)
    ));
    let (longer, _) = spend_to_self(&Keys::new(&[7, 8]));
    assert!(matches!(
        Combiner::new(vec![unsigned, pczt(longer)]).combine(),
        Err(combiner::Error::DataMismatch)
    ));
}
