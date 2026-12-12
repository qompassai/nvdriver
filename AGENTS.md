# nvidia-driver-rs: agent rules

These rules apply to every agent and subagent working in this directory. Put them in every subagent brief that could touch hardware, the original driver, or driver logic.

## Docs pointer map

- `docs/KERNEL_COMPAT.md` — kernel-version compat guards (read when a `kernel-open` build breaks on a removed kernel symbol or before adding a version guard).
- `docs/PARITY_AND_UNLOCKS.md` — parity/unlock status vs stock 580.178.04 (read before claiming any parity).

---

## 1. Exact-logic parity with the original 580.178.04 driver (7-step REA-first loop)

We are building a clean-room Rust driver that matches the **exact behavior** of NVIDIA 580.178.04 on GV100 (Tesla V100) and Maxwell–Blackwell — not approximations, guesses, or placeholder stubs.

### Mandatory 7-step development loop (never "guess -> try -> watch it break -> patch symptom")

1. **REA to map the architecture first:** Understand the subsystem's full call graph, object ownership, state machines, and lock hierarchy before writing any code.
2. **REA the exact algorithm step-by-step for each function:** Decompile/disassemble the original 580.178.04 function and its callees completely (struct layouts, field offsets, bitmasks, error ordering, hardware register sequences).
3. **Implement the full algorithm faithfully and verify offline first:** Match the derived algorithm exactly and verify bit-for-bit against Unicorn binary oracles (`tools/mock_gv100_diff.py`), unit/oracle tests, and QEMU guest tests before touching real hardware.
4. **Record canonical actions on the real card + real stock driver:** Capture baseline ioctl/RM/UVM transcripts and output digests for common workloads (open/close, alloc/free, H2D/D2H/D2D, kernel launch, streams/graphs/VMM, cuBLAS/cuBLASLt/cuFFT/cuRAND, multi-process).
5. **Replay those exact recorded actions against `nvidia_rs.ko`:** Run side-by-side (`tools/dual_gpu_parity.py --no-rebind` or disposable VFIO QEMU/KVM VMs via `tools/vm/run_vfio_guest.py`).
6. **For every failed or diverging scenario, REA what the original driver does differently:** Fix the root algorithm/architecture, never a one-off symptom.
7. **Keep all 8 V100s productive via VFIO VMs & `--no-rebind`:** All 8 Tesla V100s on `geodd03` sit in isolated single-device IOMMU groups (`40, 41, 76, 77, 129, 130, 165, 166` with `intel_iommu=on iommu=pt`), allowing parallel disposable QEMU/KVM VFIO VMs (`tools/vm/run_vfio_guest.py --bdf <bdf>`) so a kernel bug or hang costs a ~10-second VM restart instead of a bare-metal host reboot. Never rebind a GPU back to stock `nvidia.ko` after `nvidia_rs.ko` or `vfio-pci` has touched it unless explicitly required and verified clean.

1. **Plan with REA before implementing.**
   - Before writing or changing any RM control, RM class constructor/destructor, UVM ioctl, MMU/page-table format, FIFO/runlist/CCSR sequence, FECS/GPCCS/PMU/SEC2/ACR protocol, or GR context sequence, inspect the corresponding function(s) in the closed driver (`nv-kernel.o_binary`, `nvidia-uvm.ko`, `libcuda.so.580.178.04`) using the **REA MCP tools**.
   - Do **not** guess struct layouts, field offsets, bitfields, status codes, error ordering, or hardware register sequences.

2. **Use the full REA toolset — not only Ghidra pseudocode.**
   - Combine the right REA tools for the question:
     - `procedure_pseudo_code` for high-level control flow and status ordering.
     - `procedure_assembly` / `inspect_with_objdump` / `read_bytes` when calling conventions, exact immediates, bitmasks, shifts, or struct offsets matter.
     - `procedure_callees`, `procedure_callers`, `resolve_native_call_targets`, `xrefs`, `get_call_graph`, and `trace_call_path` to follow HAL/vtable dispatches and verify every side effect.
     - `trace_native_values` to track register/struct field values through functions.
     - `inspect_kernel_module`, `inspect_native_exports`, `inspect_binary_layout`, `search_bytes`, `search_strings` for module interfaces, tables, and firmware/netlist data.
     - `compare_functions` / `correlate_static_and_runtime` / `capture_process_scenario` (userspace only — never kprobes/mmiotrace on the loaded original driver) to cross-check static analysis with observed userspace behavior.
   - Treat the shared Ghidra project as **read-only**: never call `close_binary`, `reset_investigation`, or annotation-mutating tools.

3. **Verify exact logic after implementing.**
   - Cross-check every implemented handler, bit encoding, error status, and register write sequence directly against the REA decompile/disassembly of the original driver and, where available, against the original-instruction oracles (`oracle_tests`, `channel_oracle_tests`, `tools/check_*`).
   - Whenever a live hardware probe (`runtime_engines=1`) diverges or returns a non-zero RM/UVM status, immediately inspect the failing handler and its caller in REA before patching.
   - Keep evidence categories strictly separate in notes and reports (`[T]`/`[O]` observed original behavior, `[A]`/`[D]`/`[E]` static/emulated analysis, guest QEMU tests, replacement hardware execution).

4. **Validation gate.**
   - Always pass 31/31 `tools/validate_all.sh` (including `check_kernel_module.py`: 0 GOT relocations, 0 `memcpy`/`memset`/`memmove`, stack <= 1,024 bytes, no SIMD, and `tests/kernel-module-gate/test_gate_cases.py`: while IBT is enforced, every data relocation that resolves to code must resolve to an instruction boundary and a target's entity is identified from the ELF tables rather than from a printed name (including the header-0 escape fields for extended section numbering, and a raw reserved `st_shndx` read as a special value rather than a section reference), so a printed form belonging to two entities, a shared truncation or a duplicate full name, is refused as unattributable, and the export set counts only defined symbol-table entries so a name that is only referenced is not an export, and the gate test sets `NV_RS_KERNEL_IBT=1` rather than reading the host's kernel config so a refusal expectation holds on a non-IBT host; a green check with IBT not enforced means the rule was skipped, not that the targets resolved) on a quiet tree before any hardware run.

---

## 2. Machine safety rules (geodd03)

This machine (geodd03, eight Tesla V100s) is in a data center. A hang that needs a hard power cycle costs about four hours of human response time. These rules come from two incidents on 2026-11-18 and 2026-11-19 (details in `HANDOFF.md` and `reports/incident-2026-11-19-reboot-hang.md`).

### What went wrong

1. A PCI bus reset of one GPU (`echo 1 > /sys/bus/pci/devices/<bdf>/reset`) left the card un-posted. The original `nvidia` driver then failed its next first open and crashed in its own cleanup path, inside its kernel thread `nv_open_q`.
2. That thread died holding the driver's locks. Every later open of any `/dev/nvidia*` node, on all eight GPUs, blocked forever in uninterruptible sleep (state `D`).
3. A normal `sudo reboot` was then issued. systemd (PID 1) stopped responding seconds later, while it was stopping the login session that contained the stuck processes. It never stopped another unit, so the reboot never happened. sshd and cron kept running for 50 minutes, but new logins timed out. Only a power cycle recovered the machine.

The exact kernel wait PID 1 was stuck in is not known; nothing recorded its stack. A normal reboot did work the day before, when a user process (not the driver's kernel thread) had crashed. Do not rely on that.

### Never do these

- Never reset a GPU through sysfs (`.../reset`, `.../remove` + rescan) or with `setpci` bridge resets. The original driver cannot recover from it on this board.
- Never trace the original driver with `mmiotrace` across a workload. It oopses on page-crossing copies. Any mmiotrace needs the user's explicit confirmation.
- Never run `reboot`, `shutdown`, `systemctl reboot` or `poweroff` yourself. Rebooting is the user's decision. If you believe a reboot is needed, say so and give them the procedure below.
- Never run a hardware experiment whose failure mode is "the original driver cannot initialize this GPU afterwards" without first telling the user that the cost of failure is a reboot that may hang, and getting a yes for that specific experiment. The standing approval for bring-up levels on `0000:b3:00.0` does not cover this.

### Before any action that touches a GPU or the original driver

1. Check the driver is healthy: `cat /proc/sys/kernel/tainted` shows no new oops bit, and `ps -eo stat,comm | grep -E '^D.*(nv_open_q|nvidia)'` prints nothing.
2. If either check fails, stop all GPU work. Do not run `nvidia-smi`, CUDA programs, `tools/post_reboot.sh`, `tools/gpu_binding.py` or anything else that opens `/dev/nvidia*`: each one becomes another unkillable process. Report to the user.
3. Give every command that opens `/dev/nvidia*` its own short `timeout`, run it in the foreground, and check the result before the next step. A command that times out is a stop signal, not something to retry.
4. Bring-up levels: validate first (`tools/validate_all.sh`), run only through `BRINGUP=<n> sh tools/post_reboot.sh --first-open`, one GPU (`0000:b3:00.0`), baseline before and after. If a baseline fails, stop and report.

### If the original driver has oopsed or its opens hang

Tell the user plainly, and give them this. Do not run it yourself.

- A normal reboot may hang systemd. Use the kernel's emergency path instead, from a root shell that is **already open** (new SSH logins may time out):

  ```sh
  sudo sh tools/emergency_reboot.sh --confirm
  ```

  It asks the kernel to sync and remount filesystems read-only, then restarts immediately through `/proc/sysrq-trigger`, without going through systemd or the driver's shutdown hooks.
- Before rebooting, if there is time, save evidence for root-causing: `sudo sh tools/emergency_reboot.sh --capture` writes all task stacks and PID 1's stack to `reports/`.
- Keep one root shell open in a separate SSH session for the whole duration of any hardware experiment, so the emergency path stays reachable.
- After the machine is back: `sh tools/post_reboot.sh` (health check only), then continue.

### Machine hardening in place (configured 2026-11-19 with the user's approval)

These make a failure cheaper. They do not make the rules above optional.

- **Kernel oops now restarts the machine.** `/etc/sysctl.d/90-panic-on-oops.conf` sets `kernel.panic_on_oops=1` and `kernel.panic=30`. An oops in any driver, including `nvidia_rs` during the live smoke or a bring-up run, panics the kernel and the machine restarts by itself about 30 seconds later. Every session and agent on the machine is lost when that happens, so write results to disk as you go and keep `HANDOFF.md` current before each hardware run.
- **Hardware watchdog.** `ipmi_watchdog` is loaded at boot and systemd pets it (`/etc/systemd/system.conf.d/10-watchdog.conf`, `RuntimeWatchdogSec=10min`). If PID 1 hangs again, the BMC hard-resets the machine within 10 minutes. Check it with `sudo ipmitool mc watchdog get` ("Started/Running", action "Hard Reset").
- **Crash dumps.** `kdump-tools` is installed with `crashkernel=512M-:512M`; it is active only from the first boot after 2026-11-19 (`kdump-config show` says "ready to kdump"). Dumps land in `/var/crash`. Read the dump's `dmesg` before repeating whatever caused it.
- **BMC access.** `ipmitool` is installed. `sudo ipmitool chassis power reset` works from the machine itself even when systemd is hung. Power control from another host needs the BMC's network address and credentials, which only the user has.

Do not change, disarm or work around any of these. If one of them fires, the first job of the next session is to find out why (`/var/crash`, `journalctl -b -1`, `sudo ipmitool sel elist`) and record it in `HANDOFF.md` before any further hardware work.

---

## 3. PR review and merge gate

- **Automated review approval is required before merging code changes.** Agents are only allowed to merge PRs containing code changes after an approved automated review on the latest head commit with no unresolved actionable findings.
- **Primary reviewer (CodeRabbit):** Wait for CodeRabbit to complete its review (never merge while CodeRabbit is `Review in progress`, unreviewed, or has unresolved actionable findings).
- **Rate-limit fallback (Greptile):** When CodeRabbit is `Review rate limited`, do not merge unreviewed — either wait for CodeRabbit quota to refill (`@coderabbitai review`) **or** trigger `@greptileai` and confirm a completed Greptile review on the latest head commit with all actionable findings resolved before merging.

---

## 4. Commands

Run everything from the repository root so rustup picks the pinned toolchain (`rust-toolchain.toml`, 1.100.0, target `x86_64-unknown-none`).

```sh
sh tools/validate_all.sh        # the 30-step gate; one PASS/FAIL line per step, logs in target/validate-logs/<step>.log
make modules                    # Rust core -> nv-rust.o_binary, Kbuild -> kernel-open/*.ko, then tools/check_kernel_module.py
make check                      # fmt + clippy -D warnings + `--check` of every generated table (needs REA_PYTHON)
make test                       # cargo test --workspace
make uvm-bridge                 # CONFIG_MODVERSIONS bridge for stock nvidia-uvm.ko + symbol conformance check
make modeset-bridge             # same for stock nvidia-modeset.ko
make -C src/nvidia audit-codegen && python3 tools/check_native_codegen.py
ARCH=arm64 make modules         # aarch64-unknown-none build
```

Single tests:

```sh
cargo test -p nv-rs-core <name_filter>            # unit test inside src/nvidia/src
cargo test -p nv-rs-core --test gr_load           # one integration test file from src/nvidia/tests/
sh tools/test_dma_bridge.sh                       # one C<->Rust host fixture (see the list in validate_all.sh; two of them need bash)
python3 tools/vm/run_guest.py [--iommu]           # QEMU guest tests (after tools/vm/build_guest_test.sh and build_initramfs.sh)
python3 tools/mock_gv100_diff.py                  # Unicorn oracles: Rust vs. original 580 instructions
```

Kernel tree selection: `KERNEL_UNAME`, `KERNEL_SOURCES`/`SYSSRC`, `KERNEL_OUTPUT`/`SYSOUT`. `utils.mk` turns on `LLVM=1` for clang-built kernels and the IBT flags (`-Z cf-protection=branch`, `RUSTC_BOOTSTRAP=1`) when the kernel has `CONFIG_X86_KERNEL_IBT=y`; override with `NV_RS_KERNEL_IBT=0/1`. When a `kernel-open` build breaks on a removed kernel symbol, read `docs/KERNEL_COMPAT.md` before adding a version guard: the preferred fix mirrors what stock 580 does without a guard.

Live testing on a real GPU goes through a disposable VFIO VM (`sudo python3 tools/vm/run_vfio_guest.py --bdf <bdf> --driver rust`) or `tools/dual_gpu_parity.py --no-rebind`, never by rebinding a card back to stock `nvidia.ko`.

Watch-outs:

- `tools/validate_all.sh` is not purely offline: its last step (`live`) runs `sudo -n python3 tools/run_live_control.py`, which `insmod`s `nvidia_rs.ko` with an empty `pci_target` (no GPU binding) and exercises `/dev/nvidia-rsctl`. With `kernel.panic_on_oops=1` on geodd03, a bug there restarts the machine.
- `make modules_install` refuses to run without `INSTALL_MOD_PATH` pointing at a staging directory. Replacing the working driver is done only through `./install.sh`, and only when the user asks.

## 5. Architecture

The module is a Rust static object linked into a thin C shim. The kernel does not need `CONFIG_RUST`.

```
src/common/abi   nv_rs_abi     #![no_std], forbid(unsafe)  C/Rust wire structs and ioctl layouts
src/nvidia/src   nv_rs_core    #![no_std], forbid(unsafe)  all driver logic: gpu/, mmu/, fifo/, rmapi/, uvm/, ...
src/nvidia/kernel nv_rs_kernel  staticlib, unsafe allowed   FFI boundary + live bring-up (ACR, PMU, FIFO, GR, GSP, GA10x)
kernel-open/nvidia              C                           PCI/chardev/DMA/IRQ/hwmon/dma-buf adapters -> nvidia_rs.ko
```

- **Build pipeline** (`src/nvidia/Makefile`): `rustc` is invoked directly, not through cargo, with the kernel flags from `utils.mk` (soft-float, no redzone, kernel code model, `panic=abort`). `nv_rs_abi` and `nv_rs_core` become rlibs, `nv_rs_kernel` a fat-LTO staticlib, and `ld -r --gc-sections` keeps only what is reachable from an explicit `-u nv_rs_<name>` list. **A new `#[no_mangle] nv_rs_*` export must be added to that list** or it is garbage-collected and the C side fails to link. The result, `kernel-open/nvidia/nv-rust.o_binary`, is copied to `rust-core.o` by `kernel-open/Kbuild`.
- **Cargo is for host tests only.** The workspace has two members (`src/common/abi`, `src/nvidia`); `nv_rs_kernel` is not a cargo crate and is compiled for the host only by the `tools/test_*.sh` fixtures and the VM guest build.
- **C shim rule of thumb:** each `kernel-open/nvidia/*_adapter.c` owns one kernel facility (PCI, DMA, IRQ, timers, threads, registry, ROM) and has a matching Rust module in `src/nvidia/kernel/` and a mock under `tests/<name>-mock/` that compiles the same C with `NV_RS_*_HOST_FIXTURE`. Buffer ownership and user copies stay in C; Rust receives kernel-copied bytes and sized/aligned state allocations.
- **Device nodes:** `rmapi_node.c` (RM API, the `/dev/nvidia*` ioctl surface) and `uvm_node.c` (integrated UVM) route into `kernel/rmapi_node.rs`, `rmapi_engine.rs` and `uvm_node.rs`, which dispatch into `nv_rs_core::rmapi` and `nv_rs_core::uvm`. `diagnostic.c` is the isolated `/dev/nvidia-rsctl` control node used by the live gate step. Module parameters are declared in the shim file that owns the feature (mostly `gpu_owner.c` and `rmapi_node.c`).
- **Chip selection:** `src/nvidia/src/gpu/chip_arch.rs` maps `PMC_BOOT` to an `ArchFamily` and MMU format; pre-GSP families (Maxwell, Pascal, Volta) run natively, Turing and later go through the GSP-RM transport (`gpu/gsp_*.rs`, `kernel/gsp_bringup.rs`, ABI chosen by `gsp_abi`), and GA10x has its own split-RM path in `kernel/ga10x*.rs`.
- **Sibling modules** (`kernel-open/nvidia-modeset`, `nvidia-drm`, `nvidia-peermem`) are built by the same Kbuild; `uvm_bridge` and `modeset_bridge` are separate builds that export stock-CRC symbols so unmodified `nvidia-uvm.ko` / `nvidia-modeset.ko` load against `nvidia_rs.ko`.

## 6. Kernel-object constraints

`tools/check_kernel_module.py` runs at the end of every `make modules` and fails the build on: GOT relocations, SIMD/x87 instructions, calls to `memcpy`/`memset`/`memmove`, unwind sections, or any stack frame over 1,024 bytes. In practice: no large by-value structs or arrays on the stack in `nv_rs_core`/`nv_rs_kernel`, no floating point, and large state is initialised in place (the FFI layer uses volatile byte stores for this). Panics compile to `UD2`, and `overflow-checks` is on, so an arithmetic overflow is a kernel oops.

## 7. Generated code and oracle vectors

- Files headed `// Generated by tools/...; do not edit` (e.g. `src/nvidia/src/hardware/generated.rs`, the RM API class/control tables) are regenerated with the matching `tools/generate_*.py`; `make check` runs each with `--check`.
- `*_vectors.rs` files next to a module are recorded outputs of the original driver's instructions (Unicorn or compiled-C oracles). A test that disagrees with them means the Rust is wrong; regenerate vectors only through the generating tool, never by hand.
- `*_tests.rs` sits beside the module it tests and is pulled in under `#[cfg(test)]`.

## 8. Evidence and history

- `HANDOFF.md` is the running engineering log (latest status at the top, current artifact digests); `reports/HANDOFF-history-through-2026-11-20.md` holds older history. Update `HANDOFF.md` before any hardware run.
- `reports/<topic>-rea/` holds per-subsystem reverse-engineering evidence, `analysis/` the extracted reference material from the closed driver. Keep the evidence categories from AGENTS.md §1.3 separate when adding to them.
- `docs/PARITY_AND_UNLOCKS.md` is the source of truth for what is verified on silicon versus offline only. Read it before claiming parity for anything.
