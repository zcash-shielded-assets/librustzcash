//! The Sapling bundle encoding of the ZSA transaction format.
//!
//! It is the version 5 encoding, except that the sighash information comes before each
//! signature.

use alloc::vec::Vec;
use corez::io::{self, Read, Write};
use ff::PrimeField;

use ::sapling::bundle::{Authorized, Bundle};
use zcash_encoding::{Array, CompactSize, Vector};
use zcash_protocol::value::ZatBalance;

use super::sapling::{read_base, read_zkproof};
use crate::{
    encoding::{ReadBytesExt, WriteBytesExt},
    transaction::bytes::{SaplingOutputBytes, SaplingSpendBytes},
};

/// The sighash information of a signature over all of a transaction's effecting data.
const SIGHASH_INFO_V0: [u8; 1] = [0];

fn read_signature<R: Read, T: redjubjub::SigType>(
    mut reader: R,
) -> io::Result<redjubjub::Signature<T>> {
    if Vector::read(&mut reader, |r| r.read_u8())? != SIGHASH_INFO_V0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sighash V0",
        ));
    }
    let mut bytes = [0u8; 64];
    reader.read_exact(&mut bytes)?;
    Ok(redjubjub::Signature::from(bytes))
}

fn write_signature<W: Write, T: redjubjub::SigType>(
    mut writer: W,
    sig: &redjubjub::Signature<T>,
) -> io::Result<()> {
    Vector::write(&mut writer, &SIGHASH_INFO_V0, |w, b| w.write_u8(*b))?;
    writer.write_all(&<[u8; 64]>::from(*sig))
}

/// Reads a [`Bundle`] from the ZSA transaction format.
pub(crate) fn read_bundle<R: Read>(
    mut reader: R,
) -> io::Result<Option<Bundle<Authorized, ZatBalance>>> {
    let spends = Vector::read(&mut reader, |r| SaplingSpendBytes::read(r)?.to_spend_v5())?;
    let outputs = Vector::read(&mut reader, |r| SaplingOutputBytes::read(r)?.to_output_v5())?;
    if spends.is_empty() && outputs.is_empty() {
        return Ok(None);
    }

    let mut value_balance = [0; 8];
    reader.read_exact(&mut value_balance)?;
    let value_balance = ZatBalance::from_i64_le_bytes(value_balance)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "valueBalance out of range"))?;
    let anchor = if spends.is_empty() {
        None
    } else {
        Some(read_base(&mut reader, "anchor")?)
    };

    let spend_proofs = Array::read(&mut reader, spends.len(), |r| read_zkproof(r))?;
    let spend_auth_sigs = Array::read(&mut reader, spends.len(), |r| read_signature(r))?;
    let output_proofs = Array::read(&mut reader, outputs.len(), |r| read_zkproof(r))?;
    let binding_sig = read_signature(&mut reader)?;

    let spends = spends
        .into_iter()
        .zip(spend_proofs.into_iter().zip(spend_auth_sigs))
        .map(|(spend, (zkproof, spend_auth_sig))| {
            spend.into_spend_description(
                anchor.expect("read when there are spends"),
                zkproof,
                spend_auth_sig,
            )
        })
        .collect::<Vec<_>>();
    let outputs = outputs
        .into_iter()
        .zip(output_proofs)
        .map(|(output, zkproof)| output.into_output_description(zkproof))
        .collect();

    Ok(Bundle::from_parts(
        spends,
        outputs,
        value_balance,
        Authorized { binding_sig },
    ))
}

/// Writes a [`Bundle`] in the ZSA transaction format.
pub(crate) fn write_bundle<W: Write>(
    mut writer: W,
    bundle: Option<&Bundle<Authorized, ZatBalance>>,
) -> io::Result<()> {
    let Some(bundle) = bundle else {
        CompactSize::write(&mut writer, 0)?;
        return CompactSize::write(&mut writer, 0);
    };
    let (spends, outputs) = (bundle.shielded_spends(), bundle.shielded_outputs());

    Vector::write(&mut writer, spends, |w, spend| {
        SaplingSpendBytes::from_spend_v5(spend).write(w)
    })?;
    Vector::write(&mut writer, outputs, |w, output| {
        SaplingOutputBytes::from_output_v5(output).write(w)
    })?;
    writer.write_all(&bundle.value_balance().to_i64_le_bytes())?;
    if let Some(spend) = spends.first() {
        writer.write_all(spend.anchor().to_repr().as_ref())?;
    }
    for spend in spends {
        writer.write_all(spend.zkproof())?;
    }
    for spend in spends {
        write_signature(&mut writer, spend.spend_auth_sig())?;
    }
    for output in outputs {
        writer.write_all(output.zkproof())?;
    }
    write_signature(&mut writer, &bundle.authorization().binding_sig)
}
