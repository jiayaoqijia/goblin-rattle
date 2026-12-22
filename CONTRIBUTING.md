# Contributing

Describe the concrete format, upstream version and fields affected. Add a small synthetic case in the locked generator and an independent assertion to the replay. Keep test data inert and never depend on a host executable or its filenames. Do not commit generated vectors.

For Rattle changes, review the byte offsets and error cases in the specification before editing the implementation. Build all targets on x86-64 Linux using the README instructions. Record a successful build, comparison counts and an intentional wrong value rejected at a contract or proof goal. A type error, interrupted build or development target supplies no such evidence. Do not weaken a contract or add a caller precondition to discharge a proof.

Update the profile, proof boundary, handling rules and third-party notices when they change. Contributions to this project use GPL-3.0-only.
