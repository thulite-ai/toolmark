//! The processor that a file says it is for.

/// A processor and how the names of targets for it start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Machine {
    pub(crate) name: &'static str,
    targets: &'static [&'static str],
}

const I386: Machine = machine("i386", &["i386-", "i486-", "i586-", "i686-"]);
const ARM: Machine = machine("arm", &["arm-", "armv", "armeb", "thumb"]);
const X86_64: Machine = machine("x86_64", &["x86_64"]);
const AARCH64: Machine = machine("aarch64", &["aarch64", "arm64"]);
const RISCV32: Machine = machine("riscv32", &["riscv32"]);
const RISCV64: Machine = machine("riscv64", &["riscv64"]);
const LOONGARCH: Machine = machine("loongarch", &["loongarch"]);
const POWERPC: Machine = machine("powerpc", &["powerpc-", "powerpcspe-", "ppc-"]);
const POWERPC64: Machine = machine("powerpc64", &["powerpc64", "ppc64"]);
pub(super) const WASM: Machine = machine("wasm", &["wasm"]);

const fn machine(name: &'static str, targets: &'static [&'static str]) -> Machine {
    Machine { name, targets }
}

impl Machine {
    /// Whether `target` is for this processor.
    pub(crate) fn fits(self, target: &str) -> bool {
        let processor = target.split('-').next().unwrap_or_default();
        let processor = format!("{processor}-");
        self.targets
            .iter()
            .any(|start| processor.starts_with(start))
    }
}

/// The processor for `e_machine` in the header of an ELF file.
pub(super) fn of_elf(number: u16, is_64: bool) -> Option<Machine> {
    Some(match number {
        2 | 18 | 43 => machine("sparc", &["sparc"]),
        3 => I386,
        4 => machine("m68k", &["m68k"]),
        8 => machine("mips", &["mips"]),
        20 => POWERPC,
        21 => POWERPC64,
        22 => machine("s390", &["s390"]),
        40 => ARM,
        62 => X86_64,
        83 => machine("avr", &["avr"]),
        94 => machine("xtensa", &["xtensa"]),
        105 => machine("msp430", &["msp430"]),
        164 => machine("hexagon", &["hexagon"]),
        183 => AARCH64,
        190 => machine("nvptx", &["nvptx"]),
        224 => machine("amdgpu", &["amdgcn", "amdgpu"]),
        243 if is_64 => RISCV64,
        243 => RISCV32,
        247 => machine("bpf", &["bpf"]),
        252 => machine("csky", &["csky"]),
        258 => LOONGARCH,
        _ => return None,
    })
}

/// The processor for the machine number of a PE or COFF file.
pub(super) fn of_pe(number: u16) -> Option<Machine> {
    Some(match number {
        0x014c => I386,
        0x01c0 | 0x01c2 | 0x01c4 => ARM,
        0x5032 => RISCV32,
        0x5064 => RISCV64,
        0x6232 | 0x6264 => LOONGARCH,
        0x8664 => X86_64,
        0xa641 | 0xa64e | 0xaa64 => AARCH64,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{of_elf, of_pe};

    #[test]
    fn a_target_is_for_one_processor() {
        let targets = [
            "i686-unknown-linux-gnu",
            "x86_64-unknown-linux-gnux32",
            "thumbv7em-none-eabihf",
            "arm64e-apple-ios",
            "riscv32imac-unknown-none-elf",
            "riscv64gc-unknown-linux-gnu",
            "powerpc-unknown-linux-gnu",
            "powerpc64le-unknown-linux-gnu",
        ];
        let machines = [
            of_elf(3, false),
            of_elf(62, false),
            of_elf(40, false),
            of_elf(183, true),
            of_elf(243, false),
            of_elf(243, true),
            of_elf(20, false),
            of_elf(21, true),
        ];
        for (row, machine) in machines.iter().enumerate() {
            for (column, target) in targets.iter().enumerate() {
                let fits = machine.is_some_and(|machine| machine.fits(target));
                assert_eq!(fits, row == column, "{machine:?} {target}");
            }
        }
        assert_eq!(of_pe(0x8664), of_elf(62, true));
        assert_eq!(of_elf(0, true), None);
    }
}
