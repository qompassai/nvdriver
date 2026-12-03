#!/bin/sh
set -eu
TASK_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$TASK_ROOT"
TASK_OUT="$TASK_ROOT/target/native-compute"
mkdir -p "$TASK_OUT"
RUSTC=${RUSTC:-$(command -v rustc || echo "$HOME/.cargo/bin/rustc")}
# Fixture resolution, in precedence order: an explicit OPEN_GPU_DOC_COMPUTE,
# then the analysis-tree layout under NV_RS_ANALYSIS_ROOT, then the portable
# default of a sibling open-gpu-doc checkout under $HOME (the same $HOME
# convention oracle_gsp_620.py uses for open-gpu-kernel-modules).
if [ -z "${OPEN_GPU_DOC_COMPUTE:-}" ] && [ -n "${NV_RS_ANALYSIS_ROOT:-}" ]; then
    OPEN_GPU_DOC_COMPUTE=$NV_RS_ANALYSIS_ROOT/reference/open-gpu-doc/classes/compute
fi
OPEN_GPU_DOC_COMPUTE=${OPEN_GPU_DOC_COMPUTE:-$HOME/open-gpu-doc/classes/compute}
if [ ! -d "$OPEN_GPU_DOC_COMPUTE" ]; then
    echo "SKIP: open-gpu-doc compute headers not found at $OPEN_GPU_DOC_COMPUTE (set OPEN_GPU_DOC_COMPUTE to run)" >&2
    exit 2
fi
cc -std=c11 -Wall -Wextra -Werror -I"$OPEN_GPU_DOC_COMPUTE" -c tests/native-compute/oracle.c -o "$TASK_OUT/oracle.o"
"$RUSTC" --edition=2024 --crate-name nv_rs_abi --crate-type=rlib src/common/abi/src/lib.rs -o "$TASK_OUT/libnv_rs_abi.rlib"
"$RUSTC" --edition=2024 --crate-name nv_rs_core --crate-type=rlib src/nvidia/src/lib.rs --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" -o "$TASK_OUT/libnv_rs_core.rlib"
"$RUSTC" --edition=2024 --test tests/native-compute/fixture.rs --extern nv_rs_core="$TASK_OUT/libnv_rs_core.rlib" --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" -L dependency="$TASK_OUT" -C link-arg="$TASK_OUT/oracle.o" -o "$TASK_OUT/fixture"
"$TASK_OUT/fixture"
