#!/usr/bin/env python3
"""Optional front-end check of the generated GPU kernels without a GPU or vendor SDK.

Parses the CUDA and OpenCL C source that `bbc-miner kernel --backend ...` prints with
libclang (pip wheel `libclang`, ~70 MB) and fails on any warning or error. This catches
syntax/type errors in the templates and the per-period generator; it does NOT run the
kernels (that is tests/kernel_vs_verifier.rs on real hardware).

Setup (once, outside the repo):
  python3 -m venv ~/bbc-kcheck && ~/bbc-kcheck/bin/pip install libclang==18.1.1
  mkdir -p ~/bbc-kcheck/inc && for f in opencl-c.h opencl-c-base.h __clang_cuda_builtin_vars.h; do
    curl -sfL -o ~/bbc-kcheck/inc/$f \
      https://raw.githubusercontent.com/llvm/llvm-project/llvmorg-18.1.1/clang/lib/Headers/$f; done
Run:
  ~/bbc-kcheck/bin/python scripts/kernel-syntax-check.py --miner <path/to/bbc-miner> \
      --inc ~/bbc-kcheck/inc [--heights 0,5,15000,30001]
"""
import argparse
import subprocess
import sys

import clang.cindex as ci

CUDA_SHIM = r"""
#define __device__ __attribute__((device))
#define __global__ __attribute__((global))
#define __shared__ __attribute__((shared))
#define __constant__ __attribute__((constant))
#define __host__ __attribute__((host))
#define __forceinline__ __inline__ __attribute__((always_inline))
#define __restrict__ __restrict
#include "__clang_cuda_builtin_vars.h"
struct uint4 { unsigned int x, y, z, w; };
__device__ unsigned int __shfl_sync(unsigned int, unsigned int, int, int);
__device__ int __clz(int);
__device__ int __popc(unsigned int);
__device__ unsigned int __umulhi(unsigned int, unsigned int);
__device__ unsigned int atomicAdd(unsigned int*, unsigned int);
__device__ void __syncthreads(void);
"""
WARN = ["-Wall", "-Wextra", "-Wno-unused-function", "-Wno-unused-parameter"]


def check(index, name, src, args):
    tu = index.parse(name, args=args, unsaved_files=[(name, src)])
    bad = [d for d in tu.diagnostics if d.severity >= ci.Diagnostic.Warning]
    for d in bad:
        print(f"  {name}:{d.location.line}:{d.location.column}: {d.spelling}")
    return len(bad)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--miner", required=True)
    ap.add_argument("--inc", required=True)
    ap.add_argument("--heights", default="0,5,15000,30001")
    a = ap.parse_args()
    index = ci.Index.create()
    total = 0
    for h in a.heights.split(","):
        gen = lambda b: subprocess.run([a.miner, "kernel", "--backend", b, "--height", h],
                                       check=True, capture_output=True, text=True).stdout
        n_cl = check(index, f"h{h}.cl", gen("opencl"),
                     ["-x", "cl", "-cl-std=CL1.2", "-I", a.inc, "-include", "opencl-c.h",
                      "-fsyntax-only"] + WARN)
        n_cu = check(index, f"h{h}.cu", CUDA_SHIM + gen("cuda"),
                     ["-x", "cuda", "--cuda-device-only", "-nocudainc", "-nocudalib",
                      "--cuda-gpu-arch=sm_75", "-std=c++14", "-I", a.inc, "-fsyntax-only"] + WARN)
        print(f"height {h}: opencl {n_cl} diagnostics, cuda {n_cu} diagnostics")
        total += n_cl + n_cu
    print("KERNEL SYNTAX OK" if total == 0 else f"KERNEL SYNTAX FAILED ({total})")
    sys.exit(1 if total else 0)


if __name__ == "__main__":
    main()
