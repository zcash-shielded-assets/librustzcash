//! Transaction support for the deployed ZSA (Zcash Shielded Assets) protocol.
//!
//! ZSA transactions are the version 6 transactions of [`BranchId::Zsa`]. They share their
//! version number with the [ZIP 229] format, but have a version group ID and a body layout
//! of their own: the header carries a ZIP 233 amount, every signature is prefixed by its
//! sighash information, the Orchard bundle has 612-byte note ciphertexts, and an issuance
//! bundle takes the place of the Ironwood bundle.
//!
//! What differs from the official transaction formats is kept in this module. The ZSA
//! bundles of a transaction have their own slot, [`ZsaBundles`], apart from the bundles of
//! the official formats, so those formats never have to handle a ZSA bundle.
//!
//! [ZIP 229]: https://zips.z.cash/zip-0229

use alloc::{boxed::Box, vec::Vec};
use core::fmt;

use ::transparent::bundle as transparent;
use blake2b_simd::Hash as Blake2bHash;
use corez::io::{self, Read, Write};
use orchard::{issuance::IssueBundle, zsa::OrchardZSADomain};
use zcash_encoding::Vector;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    constants::{V6_TX_VERSION, ZSA_V6_VERSION_GROUP_ID},
    value::{ZatBalance, Zatoshis},
};

use super::{
    Authorization, Authorized, EffectsOnly, Transaction, TransactionData, TxVersion, Zip244Digests,
    bytes::LegacyTransparentBundleBytes,
    components::{issuance, orchard_zsa, sapling_zsa},
    sighash::SignableInput,
    sighash_v5::{TransparentInputsDigests, transparent_sig_digest},
    txid::to_hash_zsa,
    zip248::{BundleId, BundleType, BundleVariant, ValuePoolDeltas},
};
use crate::encoding::{ReadBytesExt, WriteBytesExt};

/// The sighash information of a signature over all of a transaction's effecting data.
const SIGHASH_INFO_V0: [u8; 1] = [0];

/// The header of a ZSA transaction: the overwintered bit and the version number.
const ZSA_HEADER: u32 = (1 << 31) | V6_TX_VERSION;

/// An Orchard bundle of the ZSA protocol, whose notes carry an asset.
pub type OrchardZsaBundle<A> = orchard::Bundle<A, ZatBalance, OrchardZSADomain>;

/// The bundles of a transaction that only the ZSA protocol has.
///
/// This is empty for every transaction that is not a ZSA transaction.
pub(super) struct ZsaBundles<A: Authorization> {
    /// The Orchard bundle of a ZSA transaction that was built here.
    orchard: Option<Box<OrchardZsaBundle<A::OrchardAuth>>>,
    /// The issuance bundle.
    issue: Option<Box<IssueBundle<A::IssueAuth>>>,
    /// The 612-byte note ciphertext of each Orchard action of a transaction that was read
    /// from its encoding. [`TransactionData::orchard_bundle`] then holds the Orchard
    /// bundle, with the asset removed from each note ciphertext.
    action_enc_ciphertexts: Vec<Vec<u8>>,
}

impl<A: Authorization> Default for ZsaBundles<A> {
    fn default() -> Self {
        Self {
            orchard: None,
            issue: None,
            action_enc_ciphertexts: Vec::new(),
        }
    }
}

impl<A: Authorization> Clone for ZsaBundles<A>
where
    OrchardZsaBundle<A::OrchardAuth>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            orchard: self.orchard.clone(),
            issue: self.issue.clone(),
            action_enc_ciphertexts: self.action_enc_ciphertexts.clone(),
        }
    }
}

impl<A: Authorization> fmt::Debug for ZsaBundles<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZsaBundles")
            .field("orchard", &self.orchard)
            .field("issue", &self.issue)
            .finish_non_exhaustive()
    }
}

impl<A: Authorization> ZsaBundles<A> {
    fn is_empty(&self) -> bool {
        self.orchard.is_none() && self.issue.is_none() && self.action_enc_ciphertexts.is_empty()
    }

    /// Returns the value balance of the Orchard bundle, if there is one.
    pub(super) fn orchard_value_balance(&self) -> Option<ZatBalance> {
        self.orchard.as_ref().map(|bundle| *bundle.value_balance())
    }
}

impl ZsaBundles<Authorized> {
    /// Discards the authorizing data. The ZSA transaction digest commits to the Orchard
    /// anchor, so the anchor is kept.
    pub(super) fn into_effects(self) -> ZsaBundles<EffectsOnly> {
        ZsaBundles {
            orchard: self.orchard.map(|bundle| {
                Box::new((*bundle).map_authorization_with_anchor(
                    &mut (),
                    |_, anchor| Some(anchor),
                    |_, _, _| (),
                    |_, _| orchard::bundle::EffectsOnly,
                ))
            }),
            issue: self.issue.map(|bundle| {
                Box::new((*bundle).map_authorization(|_| orchard::issuance::EffectsOnly))
            }),
            action_enc_ciphertexts: self.action_enc_ciphertexts,
        }
    }
}

impl TxVersion {
    /// Returns the version group ID of this transaction version in the given branch.
    ///
    /// This differs from [`Self::version_group_id`] only for a ZSA transaction.
    pub fn version_group_id_for_branch(&self, consensus_branch_id: BranchId) -> u32 {
        match (self, consensus_branch_id) {
            (TxVersion::V6, BranchId::Zsa) => ZSA_V6_VERSION_GROUP_ID,
            _ => self.version_group_id(),
        }
    }
}

/// Returns whether a transaction that starts with these fields is a ZSA transaction.
pub(super) fn is_zsa_header(header: u32, version_group_id: u32) -> bool {
    (header, version_group_id) == (ZSA_HEADER, ZSA_V6_VERSION_GROUP_ID)
}

impl<A: Authorization> TransactionData<A> {
    /// Constructs the [`TransactionData`] of a ZSA transaction from its constituent parts.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_zsa(
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        orchard_bundle: Option<OrchardZsaBundle<A::OrchardAuth>>,
        issue_bundle: Option<IssueBundle<A::IssueAuth>>,
    ) -> Self {
        Self::from_parts_zsa_inner(
            lock_time,
            expiry_height,
            zip233_amount,
            transparent_bundle,
            sapling_bundle,
            None,
            ZsaBundles {
                orchard: orchard_bundle.map(Box::new),
                issue: issue_bundle.map(Box::new),
                action_enc_ciphertexts: Vec::new(),
            },
        )
    }

    fn from_parts_zsa_inner(
        lock_time: u32,
        expiry_height: BlockHeight,
        zip233_amount: Zatoshis,
        transparent_bundle: Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        sapling_bundle: Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        stripped_orchard_bundle: Option<orchard::Bundle<A::OrchardAuth, ZatBalance>>,
        zsa: ZsaBundles<A>,
    ) -> Self {
        let mut data = Self::from_parts_v6_with_zip233(
            BranchId::Zsa,
            lock_time,
            expiry_height,
            zip233_amount,
            transparent_bundle,
            sapling_bundle,
            stripped_orchard_bundle,
            None,
        );
        data.zsa = zsa;
        data.refresh_legacy_shielded_deltas();
        data
    }

    /// Returns whether this is a ZSA transaction, which has its own encoding and digests.
    pub fn is_zsa(&self) -> bool {
        self.version == TxVersion::V6 && self.consensus_branch_id == BranchId::Zsa
    }

    /// Returns the Orchard bundle of a ZSA transaction that was built here.
    ///
    /// Returns `None` for a transaction that was read from its encoding: its Orchard
    /// bundle is [`Self::orchard_bundle`], with the asset removed from each note
    /// ciphertext. [`Self::zsa_action_enc_ciphertexts`] has the complete ciphertexts.
    pub fn orchard_zsa_bundle(&self) -> Option<&OrchardZsaBundle<A::OrchardAuth>> {
        self.zsa.orchard.as_deref()
    }

    /// Returns the issuance bundle of a ZSA transaction.
    pub fn issue_bundle(&self) -> Option<&IssueBundle<A::IssueAuth>> {
        self.zsa.issue.as_deref()
    }

    /// Returns the 612-byte note ciphertext of each Orchard action of a ZSA transaction
    /// that was read from its encoding, or an empty slice for any other transaction.
    pub fn zsa_action_enc_ciphertexts(&self) -> &[Vec<u8>] {
        &self.zsa.action_enc_ciphertexts
    }

    /// Maps the bundles of a ZSA transaction from one authorization to another with
    /// fallible closures.
    ///
    /// This is for transactions made with [`Self::from_parts_zsa`].
    pub fn try_map_bundles_zsa<B: Authorization, E>(
        self,
        f_transparent: impl FnOnce(
            Option<transparent::Bundle<A::TransparentAuth, Zatoshis>>,
        ) -> Result<
            Option<transparent::Bundle<B::TransparentAuth, Zatoshis>>,
            E,
        >,
        f_sapling: impl FnOnce(
            Option<sapling::Bundle<A::SaplingAuth, ZatBalance>>,
        )
            -> Result<Option<sapling::Bundle<B::SaplingAuth, ZatBalance>>, E>,
        f_orchard: impl FnOnce(
            Option<OrchardZsaBundle<A::OrchardAuth>>,
        ) -> Result<Option<OrchardZsaBundle<B::OrchardAuth>>, E>,
        f_issue: impl FnOnce(
            Option<IssueBundle<A::IssueAuth>>,
        ) -> Result<Option<IssueBundle<B::IssueAuth>>, E>,
    ) -> Result<TransactionData<B>, E> {
        let zip233_amount = self.zip233_amount();
        Ok(TransactionData::from_parts_zsa(
            self.lock_time,
            self.expiry_height,
            zip233_amount,
            f_transparent(self.transparent_bundle)?,
            f_sapling(self.sapling_bundle.map(|bundle| *bundle))?,
            f_orchard(self.zsa.orchard.map(|bundle| *bundle))?,
            f_issue(self.zsa.issue.map(|bundle| *bundle))?,
        ))
    }

    /// Checks that the effects can be represented by the ZSA transaction format.
    pub(super) fn validate_zsa_effects(&self) -> io::Result<()> {
        let invalid = |message| Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        if self
            .transparent_bundle
            .as_ref()
            .is_some_and(|bundle| bundle.has_pq())
            || self.sprout_bundle.is_some()
            || self.ironwood_bundle.is_some()
            || self.coinbase_bundle.is_some()
            || !self.uninterpreted_bundles.is_empty()
        {
            return invalid("a bundle is not supported by the ZSA transaction format");
        }
        if self.orchard_bundle.is_some() && self.zsa.orchard.is_some() {
            return invalid("a ZSA transaction has one Orchard bundle");
        }
        let expected = ValuePoolDeltas::from_entries(
            [
                (
                    BundleType::SAPLING,
                    self.sapling_bundle.as_ref().map(|b| *b.value_balance()),
                ),
                (BundleType::ORCHARD, self.orchard_value_balance()),
                (BundleType::ZIP233_NSM, Some(-self.zip233_amount())),
            ]
            .into_iter()
            .filter_map(|(bundle_type, value)| {
                Some((BundleId::new(bundle_type, BundleVariant::DEFAULT), value?))
            }),
        )
        .expect("the bundle types are distinct");
        if !self.value_pool_deltas.iter().eq(expected.iter()) {
            return invalid("the value pool deltas differ from the bundles' value balances");
        }
        Ok(())
    }

    /// Checks that a transaction which is not a ZSA transaction has no ZSA bundle.
    pub(super) fn reject_zsa_bundles(&self) -> io::Result<()> {
        if self.zsa.is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ZSA bundles require a version 6 transaction of the ZSA consensus branch",
            ))
        }
    }
}

impl Transaction {
    /// Reads a ZSA transaction, after its version and version group ID.
    pub(super) fn read_zsa<R: Read>(mut reader: R) -> io::Result<Self> {
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);

        if reader.read_u32_le()? != u32::from(BranchId::Zsa) {
            return Err(invalid("the ZSA format requires the ZSA consensus branch"));
        }
        let lock_time = reader.read_u32_le()?;
        let expiry_height: BlockHeight = reader.read_u32_le()?.into();
        let zip233_amount = Zatoshis::from_u64(reader.read_u64_le()?)
            .map_err(|_| invalid("zip233Amount out of range"))?;

        let transparent_bundle =
            LegacyTransparentBundleBytes::read(&mut reader)?.into_authorized()?;
        for _ in transparent_bundle.iter().flat_map(|bundle| bundle.vin()) {
            if Vector::read(&mut reader, |r| r.read_u8())? != SIGHASH_INFO_V0 {
                return Err(invalid("unexpected transparent sighash info"));
            }
        }
        let sapling_bundle = sapling_zsa::read_bundle(&mut reader)?;
        let (orchard_bundle, action_enc_ciphertexts) =
            orchard_zsa::read_v6_bundle_zsa(&mut reader)?;
        let issue_bundle = issuance::read_bundle(&mut reader)?;

        Self::from_data(TransactionData::from_parts_zsa_inner(
            lock_time,
            expiry_height,
            zip233_amount,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ZsaBundles {
                orchard: None,
                issue: issue_bundle.map(Box::new),
                action_enc_ciphertexts,
            },
        ))
    }

    /// Serializes this transaction in the ZSA transaction format.
    pub fn write_zsa<W: Write>(&self, mut writer: W) -> io::Result<()> {
        if !self.is_zsa() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the ZSA format requires version 6 and the ZSA consensus branch",
            ));
        }
        self.validate_zsa_effects()?;

        writer.write_u32_le(ZSA_HEADER)?;
        writer.write_u32_le(ZSA_V6_VERSION_GROUP_ID)?;
        writer.write_u32_le(u32::from(self.consensus_branch_id))?;
        writer.write_u32_le(self.lock_time)?;
        writer.write_u32_le(u32::from(self.expiry_height))?;
        writer.write_u64_le(self.zip233_amount().into())?;

        self.write_transparent(&mut writer)?;
        for _ in self
            .transparent_bundle
            .iter()
            .flat_map(|bundle| bundle.vin())
        {
            Vector::write(&mut writer, &SIGHASH_INFO_V0, |w, b| w.write_u8(*b))?;
        }
        sapling_zsa::write_bundle(&mut writer, self.sapling_bundle.as_deref())?;
        match self.orchard_zsa_bundle() {
            Some(bundle) => orchard_zsa::write_v6_bundle_zsa(&mut writer, bundle)?,
            None => orchard_zsa::write_v6_stripped_bundle_zsa(
                &mut writer,
                self.orchard_bundle.as_deref(),
                &self.zsa.action_enc_ciphertexts,
            )?,
        }
        issuance::write_bundle(self.issue_bundle(), &mut writer)
    }
}

/// Implements the ZSA transaction signature hash, using the `txid_parts` and transparent
/// `inputs_digests` of `tx`.
///
/// Like the transaction ID, it commits to the issuance bundle where the official version 6
/// signature hash commits to the Ironwood bundle.
pub(super) fn zsa_signature_hash<A: Authorization>(
    tx: &TransactionData<A>,
    signable_input: &SignableInput<'_>,
    txid_parts: &Zip244Digests<Blake2bHash>,
    inputs_digests: Option<&TransparentInputsDigests>,
) -> Blake2bHash {
    to_hash_zsa(
        tx.consensus_branch_id,
        txid_parts.header_digest,
        transparent_sig_digest(
            tx.transparent_bundle()
                .zip(txid_parts.transparent_digests.as_ref()),
            inputs_digests,
            signable_input,
        ),
        txid_parts.sapling_digest,
        txid_parts.orchard_digest,
        txid_parts.issue_digest,
    )
}
