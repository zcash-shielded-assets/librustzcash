//! Post-quantum transparent inputs and outputs in a PCZT.
//!
//! Only single-key Bonsai spends are supported.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use zcash_script::script;

use crate::{
    address::Script,
    builder::PqInputInfo,
    bundle::{
        OutPoint,
        pq::{self, bonsai},
    },
};

use super::ParseError;

/// A post-quantum transparent spend within a partially-created transaction.
///
/// The coin being spent commits to the single-key body of [`Self::public_key`], so this
/// type cannot represent a coin and a key that do not match. Its sequence number is always
/// the final one (`0xffffffff`).
#[derive(Clone, Debug)]
pub struct PqInput<V> {
    spend: PqInputInfo<V>,
    public_key: bonsai::PublicKey,
    signature: Option<bonsai::Signature>,
    proprietary: BTreeMap<String, Vec<u8>>,
}

impl<V> PqInput<V> {
    /// Constructs an unsigned input from the builder's record.
    ///
    /// Returns `None` if the body of the coin is not a single-key Bonsai body.
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn from_info(spend: PqInputInfo<V>) -> Option<Self> {
        let public_key = bonsai::PublicKey::from_bytes(spend.single_key_body()?.public_key())
            .expect("a recognized body pushes a key of the right length");
        Some(Self {
            spend,
            public_key,
            signature: None,
            proprietary: BTreeMap::new(),
        })
    }

    /// Returns the outpoint of the coin being spent.
    pub fn outpoint(&self) -> &OutPoint {
        self.spend.outpoint()
    }

    /// Returns the coin being spent.
    pub fn coin(&self) -> &pq::Output<V> {
        self.spend.coin()
    }

    /// Returns the key that can spend the coin.
    pub fn public_key(&self) -> &bonsai::PublicKey {
        &self.public_key
    }

    /// Returns the signature of this input, which is set by a Signer.
    pub fn signature(&self) -> Option<&bonsai::Signature> {
        self.signature.as_ref()
    }

    /// Returns the proprietary fields related to the coin being spent.
    pub fn proprietary(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.proprietary
    }

    /// Stores the given proprietary value at the given key.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.proprietary.insert(key, value);
    }

    /// Returns whether this input carries a signature of `signature_digest` by its key.
    ///
    /// `signature_digest` must be the signature digest of this input in its transaction.
    #[cfg(feature = "pq-verification")]
    pub fn verify_signature(&self, signature_digest: &[u8; 32]) -> bool {
        self.signature
            .as_ref()
            .is_some_and(|signature| self.public_key.verify(signature_digest, signature))
    }

    /// Adds `signature` to this input.
    ///
    /// `signature_digest` must be the signature digest of this input in its transaction.
    /// Returns [`InvalidPqSignature`], and leaves the input as it was, if `signature` is
    /// not this input's key's signature of it.
    #[cfg(feature = "pq-verification")]
    pub fn append_signature(
        &mut self,
        signature_digest: &[u8; 32],
        signature: bonsai::Signature,
    ) -> Result<(), InvalidPqSignature> {
        if self.public_key.verify(signature_digest, &signature) {
            self.signature = Some(signature);
            Ok(())
        } else {
            Err(InvalidPqSignature)
        }
    }

    /// Returns the input script that spends the coin, or `None` if the input is unsigned.
    pub(super) fn input_script(&self) -> Option<Script> {
        self.signature.as_ref().map(|signature| {
            pq::input_script(&[signature.as_bytes()], self.spend.body())
                .expect("a single-key input script is within the limits")
        })
    }
}

impl<V: TryFrom<u64>> PqInput<V> {
    /// Parses a post-quantum PCZT input from its component parts.
    ///
    /// Returns an error if the value or the length of the signature is invalid, or if the
    /// outpoint is null.
    pub fn parse(
        prevout_txid: [u8; 32],
        prevout_index: u32,
        value: u64,
        public_key: [u8; bonsai::PUBLIC_KEY_BYTES],
        signature: Option<Vec<u8>>,
        proprietary: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, ParseError> {
        let value = V::try_from(value).map_err(|_| ParseError::InvalidValue)?;
        let public_key = bonsai::PublicKey::from_array(public_key);
        let body = public_key.single_key_body();
        let coin = pq::Output::new(value, pq::Scheme::BONSAI, pq::Commitment::from_body(&body));
        // The body is committed to by construction and is well formed, which leaves only
        // the null outpoint to refuse.
        let spend = PqInputInfo::from_parts(
            OutPoint::new(prevout_txid, prevout_index),
            coin,
            script::Code(body.to_vec()),
        )
        .map_err(|_| ParseError::NullPqPrevout)?;
        let signature = signature
            .map(|signature| bonsai::Signature::from_bytes(&signature))
            .transpose()
            .map_err(|_| ParseError::InvalidPqSignatureLength)?;
        Ok(Self {
            spend,
            public_key,
            signature,
            proprietary,
        })
    }
}

/// A post-quantum transparent output within a partially-created transaction.
#[derive(Clone, Debug)]
pub struct PqOutput<V> {
    txout: pq::Output<V>,
    user_address: Option<String>,
    proprietary: BTreeMap<String, Vec<u8>>,
}

impl<V> PqOutput<V> {
    pub(crate) fn from_txout(txout: pq::Output<V>) -> Self {
        Self {
            txout,
            user_address: None,
            proprietary: BTreeMap::new(),
        }
    }

    /// Returns the output that the transaction creates.
    pub fn txout(&self) -> &pq::Output<V> {
        &self.txout
    }

    /// Returns the user-facing address to which this output is being sent, if any.
    ///
    /// Signers must parse this address (if present) and confirm that it contains the
    /// receiver of [`Self::txout`].
    pub fn user_address(&self) -> Option<&String> {
        self.user_address.as_ref()
    }

    /// Returns the proprietary fields related to the coin being created.
    pub fn proprietary(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.proprietary
    }

    /// Sets the user-facing address that the output is being sent to.
    pub fn set_user_address(&mut self, user_address: String) {
        self.user_address = Some(user_address);
    }

    /// Stores the given proprietary value at the given key.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.proprietary.insert(key, value);
    }
}

impl<V: TryFrom<u64>> PqOutput<V> {
    /// Parses a post-quantum PCZT output from its component parts.
    ///
    /// Returns [`ParseError::InvalidValue`] if `V::try_from(value)` fails.
    pub fn parse(
        value: u64,
        scheme: u8,
        commitment: [u8; pq::COMMITMENT_BYTES],
        user_address: Option<String>,
        proprietary: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, ParseError> {
        let value = V::try_from(value).map_err(|_| ParseError::InvalidValue)?;
        Ok(Self {
            txout: pq::Output::new(
                value,
                pq::Scheme::from_byte(scheme),
                pq::Commitment::from_bytes(commitment),
            ),
            user_address,
            proprietary,
        })
    }
}

/// The signature given for a post-quantum input is not its key's signature of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPqSignature;

impl core::fmt::Display for InvalidPqSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the signature is not valid for the PQ input")
    }
}

impl core::error::Error for InvalidPqSignature {}
