//! The registry scan for an armeabi-v7a `libg.so`.
//!
//! What the calls are matched by is shared with the arm64 scan and described
//! in [`shapes`]; this file only reads the arguments out of the Thumb-2 code.
//!
//! An address is built in two steps, position-independently: a constant is
//! loaded from a literal pool (or with `movw`/`movt`), then `add rd, pc` turns
//! it into an address. The decoder knows those, the moves that pass values
//! along, and the direct calls. Every other instruction is assumed to
//! overwrite the registers it may name, so an argument is only ever read back
//! when its whole construction was seen. Literal pools sit inside the code and
//! are decoded as if they were instructions; that can only lose an argument,
//! and the checks on the result count what was found.

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};

use super::shapes::{self, Call, Value};
use super::{Elf, u16_at, u32_at};

/// One instruction, reduced to its effect on the tracked registers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    /// `rd = imm` (`movs`, `mov.w`, `movw`, `mvn`).
    Set(u8, u32),
    /// `movt`: replace the top half of a known immediate.
    Top(u8, u32),
    /// `ldr rd, [pc, #…]`: the word at this address.
    Literal(u8, u64),
    /// `add rd, pc`: the constant in `rd` becomes an address.
    AddPc(u8),
    /// `mov rd, rm`.
    Copy { rd: u8, rm: u8 },
    /// `bl target`.
    Call(u64),
    /// `blx`: a call whose arguments are not read.
    CallOther,
    /// `b target`: execution goes on there.
    Branch(u64),
    /// `bx`, `tbb`, a load of `pc`: the next instruction is not reached from
    /// this one.
    Jump,
    /// `it`: this many following instructions are conditional.
    If(u8),
    /// Anything else: a mask of the registers it may write.
    Clobber(u32),
}

const PC: u8 = 15;

/// Whether `first` starts a 32-bit instruction.
fn is_wide(first: u16) -> bool {
    first >> 11 >= 0b11101
}

/// Decode a 16-bit instruction at `pc`.
fn narrow(insn: u16, pc: u64) -> Op {
    let low = (insn & 7) as u8;
    let high = ((insn >> 8) & 7) as u8;
    let imm8 = u32::from(insn & 0xff);
    let one = |register: u8| Op::Clobber(1 << register);
    let load_low = |is_load: bool| Op::Clobber(u32::from(is_load) << low);
    match insn >> 12 {
        0b0000 | 0b0001 => one(low),
        0b0010 | 0b0011 => match (insn >> 11) & 3 {
            0 => Op::Set(high, imm8),
            1 => Op::Clobber(0),
            _ => one(high),
        },
        0b0100 => match insn >> 10 {
            // tst, cmp and cmn only set flags.
            0b01_0000 if matches!((insn >> 6) & 15, 8 | 10 | 11) => Op::Clobber(0),
            0b01_0000 => one(low),
            0b01_0001 => {
                let rm = ((insn >> 3) & 15) as u8;
                let rd = low | ((insn >> 4) & 8) as u8;
                match (insn >> 8) & 3 {
                    0 if rd == PC => Op::Jump,
                    0 if rm == PC => Op::AddPc(rd),
                    0 => one(rd),
                    1 => Op::Clobber(0),
                    2 if rd == PC => Op::Jump,
                    2 => Op::Copy { rd, rm },
                    _ if insn & 0x80 != 0 => Op::CallOther,
                    _ => Op::Jump,
                }
            }
            _ => Op::Literal(high, ((pc + 4) & !3) + u64::from(imm8) * 4),
        },
        // Register offset: the first three opcodes are stores.
        0b0101 => load_low((insn >> 9) & 7 > 2),
        0b0110..=0b1000 => load_low(insn & 0x800 != 0),
        0b1001 => Op::Clobber(u32::from(insn & 0x800 != 0) << high),
        0b1010 => one(high),
        0b1011 => match (insn >> 8) & 15 {
            // sxt/uxt and rev.
            0b0010 | 0b1010 => one(low),
            // pop, with or without pc.
            0b1100 => Op::Clobber(imm8),
            0b1101 => Op::Jump,
            0b1111 if insn & 15 != 0 => Op::If(4 - (insn & 15).trailing_zeros() as u8),
            _ => Op::Clobber(0),
        },
        // stm writes its base back; ldm writes the list and maybe the base.
        0b1100 if insn & 0x800 == 0 => one(high),
        0b1100 => Op::Clobber(imm8 | (1 << high)),
        0b1110 => {
            let offset = i64::from((i32::from(insn & 0x7ff) << 21) >> 20);
            Op::Branch((pc + 4).wrapping_add_signed(offset) & 0xffff_ffff)
        }
        _ => Op::Clobber(0),
    }
}

/// Decode a 32-bit instruction at `pc`, given as its two halfwords.
fn wide(first: u16, second: u16, pc: u64) -> Op {
    let rn = (first & 15) as u8;
    let rt = (second >> 12) as u8;
    let rd = ((second >> 8) & 15) as u8;
    let bit = |register: u8| {
        if register == PC { 0 } else { 1u32 << register }
    };
    let loads = first & 0x10 != 0;

    // Coprocessor and VFP: `vmov` and `mrc` write core registers.
    if first & 0xec00 == 0xec00 {
        return Op::Clobber(if loads { bit(rt) | bit(rn) } else { bit(rn) });
    }
    // Load and store multiple.
    if first & 0xfe40 == 0xe800 {
        if loads && second & 0x8000 != 0 {
            return Op::Jump;
        }
        let base = if first & 0x20 != 0 { bit(rn) } else { 0 };
        let list = if loads { u32::from(second) } else { 0 };
        return Op::Clobber(base | list);
    }
    // Dual, exclusive and table branch.
    if first & 0xfe40 == 0xe840 {
        if first & 0xfff0 == 0xe8d0 && second & 0xffe0 == 0xf000 {
            return Op::Jump;
        }
        // P or W set: `ldrd`/`strd`.
        if first & 0x0120 != 0 {
            let values = if loads { bit(rt) | bit(rd) } else { 0 };
            let base = if first & 0x20 != 0 { bit(rn) } else { 0 };
            return Op::Clobber(values | base);
        }
        return Op::Clobber(bit(rt) | bit(rd) | bit((second & 15) as u8));
    }
    // Data processing, shifted register.
    if first & 0xfe00 == 0xea00 {
        if first & 0xffef == 0xea4f && second & 0x70f0 == 0 {
            return Op::Copy {
                rd,
                rm: (second & 15) as u8,
            };
        }
        return Op::Clobber(bit(rd));
    }
    let imm8 = u32::from(second & 0xff);
    let imm3 = u32::from((second >> 12) & 7);
    let i = u32::from((first >> 10) & 1);
    if first & 0xf800 == 0xf000 {
        if second & 0x8000 == 0 {
            let imm16 = (u32::from(rn) << 12) | (i << 11) | (imm3 << 8) | imm8;
            return match first & 0xfbf0 {
                0xf240 => Op::Set(rd, imm16),
                0xf2c0 => Op::Top(rd, imm16),
                _ => {
                    let value = expand((i << 11) | (imm3 << 8) | imm8);
                    match first & 0xfbef {
                        0xf04f => Op::Set(rd, value),
                        0xf06f => Op::Set(rd, !value),
                        _ => Op::Clobber(bit(rd)),
                    }
                }
            };
        }
        // Branches and miscellaneous control.
        let s = u32::from((first >> 10) & 1);
        let j1 = u32::from((second >> 13) & 1);
        let j2 = u32::from((second >> 11) & 1);
        let offset = (s << 24)
            | ((!(j1 ^ s) & 1) << 23)
            | ((!(j2 ^ s) & 1) << 22)
            | (u32::from(first & 0x3ff) << 12)
            | (u32::from(second & 0x7ff) << 1);
        let offset = i64::from(((offset << 7) as i32) >> 7);
        let target = (pc + 4).wrapping_add_signed(offset) & 0xffff_ffff;
        return match second & 0xd000 {
            0xd000 => Op::Call(target),
            0xc000 => Op::CallOther,
            0x9000 => Op::Branch(target),
            // `mrs` writes a register; conditional branches do not.
            _ if first & 0xffe0 == 0xf3e0 => Op::Clobber(bit(rd)),
            _ => Op::Clobber(0),
        };
    }
    // Single loads and stores.
    if first & 0xfe00 == 0xf800 {
        // Post- and pre-indexed forms write the base back.
        let writes_back = first & 0x80 == 0 && second & 0x0900 == 0x0900 && rn != PC;
        let base = if writes_back { bit(rn) } else { 0 };
        if !loads {
            return Op::Clobber(base);
        }
        // `ldr.w rt, [pc, #±imm12]`.
        if first & 0xff7f == 0xf85f && rt != PC {
            let at = (pc + 4) & !3;
            let imm = u64::from(second & 0xfff);
            let target = if first & 0x80 != 0 {
                at + imm
            } else {
                at.wrapping_sub(imm)
            };
            return Op::Literal(rt, target);
        }
        if rt == PC && first & 0x60 == 0x40 {
            return Op::Jump;
        }
        return Op::Clobber(bit(rt) | base);
    }
    // NEON loads and stores may write the base back.
    if first & 0xff00 == 0xf900 {
        return Op::Clobber(bit(rn));
    }
    // Long multiplies write two registers.
    if first & 0xff80 == 0xfb80 {
        return Op::Clobber(bit(rt) | bit(rd));
    }
    Op::Clobber(bit(rd))
}

/// The architecture's `ThumbExpandImm`.
fn expand(imm12: u32) -> u32 {
    let byte = imm12 & 0xff;
    if imm12 >> 10 == 0 {
        match imm12 >> 8 {
            0 => byte,
            1 => byte * 0x0001_0001,
            2 => byte * 0x0100_0100,
            _ => byte * 0x0101_0101,
        }
    } else {
        (0x80 | (imm12 & 0x7f)).rotate_right(imm12 >> 7)
    }
}

/// How many instructions are read on past a `b`.
const FOLLOW: u8 = 8;

/// Every `bl` in `code` (mapped at `va`) whose `r1` is a known address.
/// `literal` reads the word at an address for a literal-pool load.
///
/// The code is read front to back, with one detour: a function too long to
/// reach its literal pool puts it in the middle and branches over it, often to
/// the call the arguments were built for. So a `b` is followed for up to
/// [`FOLLOW`] instructions before reading goes on after it.
fn calls(code: &[u8], va: u64, literal: impl Fn(u64) -> Option<u32>) -> Vec<Call> {
    let mut registers: [Option<Value>; 16] = [None; 16];
    let mut calls = Vec::new();
    let mut conditional = 0u8;
    let mut offset = 0usize;
    // While following a branch: where to go back to, and the budget left.
    let mut detour: Option<(usize, u8)> = None;
    loop {
        if let Some((back, left)) = detour {
            if left == 0 {
                detour = None;
                offset = back;
                registers = [None; 16];
            } else {
                detour = Some((back, left - 1));
            }
        }
        let Ok(first) = u16_at(code, offset) else {
            break;
        };
        let pc = va + offset as u64;
        let op = if is_wide(first) {
            let Ok(second) = u16_at(code, offset + 2) else {
                break;
            };
            offset += 4;
            wide(first, second, pc)
        } else {
            offset += 2;
            narrow(first, pc)
        };
        // A conditional instruction leaves its destination unknown.
        let skippable = conditional > 0;
        conditional = conditional.saturating_sub(1);
        let mut set = |rd: u8, value: Option<Value>| {
            registers[usize::from(rd)] = value.filter(|_| !skippable);
        };
        match op {
            Op::Set(rd, value) => set(rd, Some(Value::Immediate(value.into()))),
            Op::Top(rd, top) => {
                let value = match registers[usize::from(rd)] {
                    Some(Value::Immediate(old)) => {
                        Some(Value::Immediate((old & 0xffff) | (u64::from(top) << 16)))
                    }
                    _ => None,
                };
                registers[usize::from(rd)] = value.filter(|_| !skippable);
            }
            Op::Literal(rd, at) => set(rd, literal(at).map(|word| Value::Immediate(word.into()))),
            Op::AddPc(rd) => {
                let value = match registers[usize::from(rd)] {
                    Some(Value::Immediate(offset)) => {
                        Some(Value::Address(offset.wrapping_add(pc + 4) & 0xffff_ffff))
                    }
                    _ => None,
                };
                registers[usize::from(rd)] = value.filter(|_| !skippable);
            }
            Op::Copy { rd, rm } => {
                let value = registers[usize::from(rm)];
                registers[usize::from(rd)] = value.filter(|_| !skippable);
            }
            Op::Call(target) => {
                if matches!(registers[1], Some(Value::Address(_))) {
                    calls.push(Call {
                        target,
                        args: [registers[0], registers[1], registers[2], registers[3]],
                    });
                }
                clobber_caller_saved(&mut registers);
                // The call a branch was followed to has been read.
                if let Some((_, left)) = &mut detour {
                    *left = 0;
                }
            }
            Op::CallOther => clobber_caller_saved(&mut registers),
            Op::Branch(target) => match target
                .checked_sub(va)
                .and_then(|target| usize::try_from(target).ok())
                .filter(|target| *target < code.len())
            {
                Some(target) if detour.is_none() => {
                    detour = Some((offset, FOLLOW));
                    offset = target;
                }
                _ => {
                    if let Some((_, left)) = &mut detour {
                        *left = 0;
                    } else {
                        registers = [None; 16];
                    }
                }
            },
            Op::Jump => {
                registers = [None; 16];
                if let Some((_, left)) = &mut detour {
                    *left = 0;
                }
            }
            Op::If(count) => conditional = count,
            Op::Clobber(mask) => {
                for (register, value) in registers.iter_mut().enumerate() {
                    if mask & (1 << register) != 0 {
                        *value = None;
                    }
                }
            }
        }
    }
    calls
}

/// A call may overwrite r0–r3, r12 and the link register.
fn clobber_caller_saved(registers: &mut [Option<Value>; 16]) {
    for register in [0, 1, 2, 3, 12, 14] {
        registers[register] = None;
    }
}

/// Run the registry scan over an ARMv7 `libg.so`.
pub(super) fn scan(data: &[u8], elf: &Elf<'_>) -> Result<(BTreeMap<u32, String>, String)> {
    ensure!(elf.bitness == 32, "an ARMv7 libg.so has to be a 32-bit ELF");
    let (text_offset, text_va, text_size) = elf.executable()?;
    let code = data
        .get(text_offset..text_offset + text_size)
        .context("the executable segment runs past the end of the library")?;
    let literal = |va: u64| u32_at(data, elf.file_offset(va)?).ok();
    shapes::registry(data, elf, &calls(code, text_va, literal), "ARMv7")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::MIN_TABLES;
    use crate::native::shapes::binder_arguments;

    // Encodings from `llvm-mc -triple=thumbv7 -show-encoding`.
    #[test]
    fn decodes_the_argument_builders() {
        // ldr r1, [pc, #240] at 0x9fd60
        assert_eq!(narrow(0x493c, 0x9fd60), Op::Literal(1, 0x9fe54));
        // movs r2, #7 / add r1, pc / mov r0, r5
        assert_eq!(narrow(0x2207, 0), Op::Set(2, 7));
        assert_eq!(narrow(0x4479, 0), Op::AddPc(1));
        assert_eq!(narrow(0x4628, 0), Op::Copy { rd: 0, rm: 5 });
        // mov.w r2, #-1 / movw r1, #0x1234 / movt r1, #0x5678
        assert_eq!(wide(0xf04f, 0x32ff, 0), Op::Set(2, u32::MAX));
        assert_eq!(wide(0xf241, 0x2134, 0), Op::Set(1, 0x1234));
        assert_eq!(wide(0xf2c5, 0x6178, 0), Op::Top(1, 0x5678));
        // ldr.w r1, [pc, #8] at 0x102
        assert_eq!(wide(0xf8df, 0x1008, 0x102), Op::Literal(1, 0x10c));
        // bl at 0x9fd6a
        assert_eq!(wide(0xf223, 0xfa9d, 0x9fd6a), Op::Call(0x2c32a8));
    }

    #[test]
    fn decodes_control_flow_and_clobbers() {
        // b, bx lr, pop {r4, pc}, b.w
        assert_eq!(narrow(0xe066, 0xaf2d4), Op::Branch(0xaf3a4));
        assert_eq!(narrow(0x4770, 0), Op::Jump);
        assert_eq!(narrow(0xbd10, 0), Op::Jump);
        assert_eq!(wide(0xf06a, 0xba03, 0xafc62), Op::Branch(0x11a06c));
        // blx r8 / ittt eq
        assert_eq!(narrow(0x47c0, 0), Op::CallOther);
        assert_eq!(narrow(0xbf02, 0), Op::If(3));
        // str r1, [sp] writes nothing; ldr r1, [r0] writes r1
        assert_eq!(narrow(0x9100, 0), Op::Clobber(0));
        assert_eq!(narrow(0x6801, 0), Op::Clobber(1 << 1));
        // strd r2, r0, [sp] / ldrd r2, r3, [r0]
        assert_eq!(wide(0xe9cd, 0x2000, 0), Op::Clobber(0));
        assert_eq!(wide(0xe9d0, 0x2300, 0), Op::Clobber(0b1100));
    }

    #[test]
    fn tracks_binder_arguments() {
        let words: [u16; 7] = [
            0x4902, // ldr  r1, [pc, #8]
            0x2237, // movs r2, #55
            0x2300, // movs r3, #0
            0x4479, // add  r1, pc
            0xf000, 0xf800, // bl   next
            0xf000, // (cut off)
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let calls = calls(&code, 0x1000, |at| (at == 0x100c).then_some(0x5000));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].target, 0x100c);
        assert_eq!(binder_arguments(&calls[0]), Some((55, 0x600a)));
    }

    #[test]
    fn follows_a_branch_over_a_literal_pool() {
        let words: [u16; 9] = [
            0x4903, // ldr  r1, [pc, #12]
            0x2237, // movs r2, #55
            0x2300, // movs r3, #0
            0x4479, // add  r1, pc
            0xe002, // b    over the pool
            0x4770, 0x4770, 0x4770, // (pool)
            0xf000, // bl, cut after this halfword
        ];
        let mut code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        code.extend(0xf800u16.to_le_bytes());
        let calls = calls(&code, 0x1000, |_| Some(0x5000));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(binder_arguments(&calls[0]), Some((55, 0x600a)));
    }

    /// Against a real ARMv7 library: `HD_LIBG_ARMV7=/path/to/libg.so cargo test -- --ignored`.
    #[test]
    #[ignore = "needs a real ARMv7 libg.so via HD_LIBG_ARMV7"]
    fn scans_a_real_library() {
        let path = std::env::var_os("HD_LIBG_ARMV7").expect("set HD_LIBG_ARMV7");
        let data = std::fs::read(path).unwrap();
        let map = crate::native::TypeMap::scan(&data).unwrap();
        assert!(map.tables.len() >= MIN_TABLES, "{}", map.evidence);
        assert!(map.tables.values().all(|name| !name.is_empty()));
        eprintln!("{}", map.evidence);
    }
}
