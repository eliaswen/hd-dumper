//! Finding the registry by the shape of its calls, on the ABIs that pass every
//! argument in a register. The per-ABI decoders produce the [`Call`]s.
//!
//! It reads the same two kinds of call as the x86 scan — `binder(object,
//! &name, type, 0)` and `static_init(&slot, literal)` — but pins nothing to a
//! build. On arm64 every argument travels in a register, so each piece is found
//! by its shape and then checked:
//!
//! - the **binder** is the call target that most often receives `x1` = a global
//!   address, `w2` = a constant and `w3` = 0, and it has to win outright;
//! - the **initialiser** is the call target that most often receives `x0` = one
//!   of the binder's name slots and `x1` = a global (the encrypted literal);
//! - the **key**: every registered name starts with `data/`, which gives the
//!   key's first bytes. The full 128-byte key is the majority, position by
//!   position, over every place those bytes occur in the library, and the
//!   result has to occur there verbatim before any name is decrypted with it.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, ensure};

use super::{Elf, LITERAL_TABLE_LEN, MAX_LITERAL, MIN_TABLES};

/// What every registered name begins with.
const PREFIX: &[u8] = b"data/";

/// A register's known contents.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Value {
    /// An address built relative to the program counter.
    Address(u64),
    Immediate(u64),
}

/// One direct call, with the first four argument registers as far as they are known.
#[derive(Clone, Copy, Debug)]
pub(super) struct Call {
    pub(super) target: u64,
    pub(super) args: [Option<Value>; 4],
}

/// `binder(object, &name, type, 0)`: the type number and name slot.
pub(super) fn binder_arguments(call: &Call) -> Option<(u32, u64)> {
    match call.args {
        [
            _,
            Some(Value::Address(slot)),
            Some(Value::Immediate(kind)),
            Some(Value::Immediate(0)),
        ] => u32::try_from(kind).ok().map(|kind| (kind, slot)),
        _ => None,
    }
}

/// The target called most often by calls that `matches`, with its count and the
/// runner-up's.
fn most_called(calls: &[Call], matches: impl Fn(&Call) -> bool) -> Option<(u64, usize, usize)> {
    let mut counts: HashMap<u64, usize> = HashMap::new();
    for call in calls.iter().filter(|call| matches(call)) {
        *counts.entry(call.target).or_default() += 1;
    }
    let mut ranked: Vec<(u64, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let (target, count) = *ranked.first()?;
    Some((target, count, ranked.get(1).map_or(0, |entry| entry.1)))
}

/// Find the registry among `calls` and decrypt its table names.
pub(super) fn registry(
    data: &[u8],
    elf: &Elf<'_>,
    calls: &[Call],
    abi: &str,
) -> Result<(BTreeMap<u32, String>, String)> {
    // The binder.
    let (binder, binder_calls, runner_up) =
        most_called(calls, |call| binder_arguments(call).is_some())
            .context("no call in this library looks like the registry binder")?;
    ensure!(
        binder_calls >= MIN_TABLES,
        "the likeliest registry binder (0x{binder:x}) has only {binder_calls} calls; refusing to guess at this build"
    );
    ensure!(
        binder_calls > 2 * runner_up,
        "two call targets look like the registry binder ({binder_calls} and {runner_up} calls); refusing to guess"
    );
    let mut registry: BTreeMap<u32, u64> = BTreeMap::new();
    let mut unresolved = 0usize;
    for call in calls.iter().filter(|call| call.target == binder) {
        match binder_arguments(call) {
            Some((kind, slot)) => {
                registry.insert(kind, slot);
            }
            None => unresolved += 1,
        }
    }

    // The initialiser that fills the binder's name slots.
    let is_slot = |call: &Call| match call.args {
        [Some(Value::Address(slot)), Some(Value::Address(_)), ..] => {
            registry.values().any(|known| *known == slot)
        }
        _ => false,
    };
    let (initialiser, initialised, _) = most_called(calls, is_slot)
        .context("no call in this library stores the registry's name slots")?;
    ensure!(
        initialised >= MIN_TABLES,
        "the likeliest name-slot initialiser (0x{initialiser:x}) fills only {initialised} of the {} slots; \
         refusing to guess at this build",
        registry.len()
    );
    // The initialiser stores every encrypted string the client has, not only
    // the registry's, so only the binder's slots are kept.
    let mut literals: HashMap<u64, usize> = HashMap::new();
    for call in calls
        .iter()
        .filter(|call| call.target == initialiser && is_slot(call))
    {
        if let [
            Some(Value::Address(slot)),
            Some(Value::Address(literal)),
            ..,
        ] = call.args
            && let Some(offset) = elf.file_offset(literal)
        {
            literals.insert(slot, offset);
        }
    }

    let key = key(data, literals.values().copied())?;

    let mut tables = BTreeMap::new();
    for (kind, slot) in &registry {
        let Some(name) = literals
            .get(slot)
            .and_then(|offset| decrypt(data, *offset, &key))
        else {
            continue;
        };
        let Some(stem) = name
            .strip_prefix("data/")
            .and_then(|name| name.strip_suffix(".csv"))
        else {
            continue;
        };
        tables.insert(*kind, stem.to_string());
    }
    ensure!(
        tables.len() >= MIN_TABLES,
        "the binder scan recovered only {} table names out of {} registered ({unresolved} unresolved binder calls); \
         refusing to guess at this build",
        tables.len(),
        registry.len()
    );
    ensure!(
        tables.len() * 2 > registry.len(),
        "more than half of the {} registered names are not data tables; the key does not match this build",
        registry.len()
    );

    let evidence = format!(
        "binder scan of the {abi} libg.so: binder 0x{binder:x}, {binder_calls} binder calls, \
         {unresolved} unresolved, name slots from 0x{initialiser:x}, {} tables",
        tables.len()
    );
    Ok((tables, evidence))
}

/// Recover the 128-byte literal key from the encrypted names at `literals`.
fn key(data: &[u8], literals: impl Iterator<Item = usize>) -> Result<Vec<u8>> {
    // Every name starts with `data/`, so every literal starts with the same
    // `data/`-XOR-key bytes; one prefix has to cover most of them.
    let mut prefixes: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut total = 0usize;
    for offset in literals {
        let Some(bytes) = data.get(offset..offset + PREFIX.len()) else {
            continue;
        };
        let prefix: Vec<u8> = bytes
            .iter()
            .zip(PREFIX)
            .map(|(byte, plain)| byte ^ plain)
            .collect();
        *prefixes.entry(prefix).or_default() += 1;
        total += 1;
    }
    let (prefix, count) = prefixes
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .context("no encrypted name literal could be read")?;
    ensure!(
        count * 2 > total,
        "the encrypted names do not share a key prefix ({count} of {total}); refusing to guess at this build"
    );

    // The rest of the key: the majority byte at each position over every place
    // the prefix occurs.
    let starts: Vec<usize> = data
        .windows(LITERAL_TABLE_LEN)
        .enumerate()
        .filter(|(_, window)| window.starts_with(&prefix))
        .map(|(start, _)| start)
        .collect();
    ensure!(
        !starts.is_empty(),
        "the key prefix does not occur in this library"
    );
    let mut key = Vec::with_capacity(LITERAL_TABLE_LEN);
    for position in 0..LITERAL_TABLE_LEN {
        let mut counts = [0usize; 256];
        for start in &starts {
            counts[usize::from(data[start + position])] += 1;
        }
        let byte = (0..=255u8)
            .max_by_key(|byte| counts[usize::from(*byte)])
            .expect("256 candidates");
        key.push(byte);
    }
    ensure!(
        data.windows(LITERAL_TABLE_LEN)
            .any(|window| window == key.as_slice()),
        "the reconstructed key does not occur in this library; refusing to decrypt names with it"
    );
    Ok(key)
}

/// Decrypt the name at file `offset`, or `None` when it decrypts to nothing.
fn decrypt(data: &[u8], offset: usize, key: &[u8]) -> Option<String> {
    let mut out = String::new();
    for index in 0..MAX_LITERAL {
        let byte = *data.get(offset.checked_add(index)?)? ^ key[index % key.len()];
        if byte == 0 || !(byte.is_ascii_graphic() || byte == b' ') {
            break;
        }
        out.push(byte as char);
    }
    (out.len() >= 4).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_a_key_that_occurs_verbatim() {
        let key: Vec<u8> = (0..LITERAL_TABLE_LEN as u32)
            .map(|i| (i * 37 + 11) as u8)
            .collect();
        let mut data = vec![0u8; 64];
        data.extend_from_slice(&key);
        let mut offsets = Vec::new();
        for name in ["data/fields.csv", "data/money.csv", "data/animal_goods.csv"] {
            offsets.push(data.len());
            data.extend(name.bytes().enumerate().map(|(i, b)| b ^ key[i]));
            data.push(0xff);
        }
        let recovered = super::key(&data, offsets.iter().copied()).unwrap();
        assert_eq!(recovered, key);
        assert_eq!(
            decrypt(&data, offsets[1], &recovered).as_deref(),
            Some("data/money.csv")
        );
    }
}
