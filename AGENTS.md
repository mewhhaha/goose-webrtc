# Contributing to goose-webrtc

The library is Goose alone, written from the RFCs that each file names. C and
Python may only appear in tests.

## Rules for the code

- Only `src/webrtc/sys.goose` may call the operating system, apart from
  `random_bytes`. Everything else has to build without the Linux host.
- A `Peer` never reads a clock. Times come in as arguments, so tests can run
  hours in a second.
- `Peer` has a fixed size, so that programs can keep many in an array.
- Drop what the network may have broken. Close the connection only for what
  proves that it cannot work. Abort only on mistakes in the caller's code.
- Check a message's authenticity before it changes any state.
- Cryptography belongs in goose-crypto. Compare secrets with `crypto::equal`.

## Before a change lands

Run this at both `GOOSE_OPT=-O0` and `-O2`:

```sh
./build.sh
.venv/bin/python tests/test.py
.venv/bin/python tests/browser.py
./tests/build_source.sh
.venv/bin/python tests/screen.py
```

`TRACE=1` prints how the estimate, the queue and the delays developed. After a
change to `speed.goose` or to the pacing, look at `narrow`, `lossy` and
`slides` that way, since a passing test can hide a slow recovery.
