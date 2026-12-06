NIST ACVP ML-DSA (FIPS 204) vectors, ML-DSA-65 subset, extracted from
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
(`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`,
`internalProjection.json`, fetched 2026-12-06). Pre-hash and external-mu groups are
omitted (BBC uses pure ML-DSA with a context string). Hex fields are copied verbatim.

Hashes of the committed vector files. A change to any of them must be a reviewed commit:
CI fails if the SHA3-256 values do not match (`vector_files_match_pinned_hashes` in
`tests/mldsa_conformance.rs`); the SHA-256 values are for checking by hand with `sha256sum`.

SHA-256:

```
2a2b10ee862cb545e7ac12aa5fc6f635a92f7abbf5e12bb346d2ff29f81541c0  mldsa65_keygen.txt
77e4e1ae629683d589be11c7d07219e7954ccd9c67d09bd8c554ca32d0cbaec6  mldsa65_siggen.txt
43aa36963392d9416e87a7133317897677cbf635ccf33712297e09e06710b3fd  mldsa65_sigver.txt
```

SHA3-256 (enforced):

```
32619d850795bbde4becc2ffb5e4df4b5fc7e6f66f98e42bf80984526fa5ed62  mldsa65_keygen.txt
64633a3ee06b9ff9a01eb7ecf481595d9ecc90052f891f15f6208a731f4bdf89  mldsa65_siggen.txt
0045397dda7132e6b3827e4cd7f9804b06bc500906f7b5b3ba10bbc169cd1d19  mldsa65_sigver.txt
```
