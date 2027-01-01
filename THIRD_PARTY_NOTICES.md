# Third-Party Software Notices and Licenses

SilkGate is licensed under the Apache License, Version 2.0 (see `LICENSE`).

Prebuilt `silkgate` binaries, the embedded Web Admin UI, and official container images
incorporate third-party open-source components under permissive licenses (`Apache-2.0`,
`MIT`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Unicode-3.0`, `Zlib`, and `Unlicense`).
This document reproduces the applicable dependency inventory, native C/toolchain notices,
copyright statements, upstream `NOTICE` disclosures, and full license texts.

---

## 1. Embedded Web Admin UI Runtime Dependencies

- **`preact` 10.29.8** (`MIT`) — <https://github.com/preactjs/preact>
  - Copyright (c) 2015-present Jason Miller

---

## 2. Statically Linked Native & Toolchain Runtimes

- **`mimalloc` C allocator** (vendored via `libmimalloc-sys`, `MIT`) — <https://github.com/microsoft/mimalloc>
  - Copyright (c) 2018-2025 Microsoft Corporation, Daan Leijen
- **`musl` C standard library** (statically linked in `*-unknown-linux-musl` binary & OCI distributions, `MIT` / `BSD-2-Clause` / `BSD-3-Clause` / `ISC`) — <https://musl.libc.org>
  - Copyright © 2005-2020 Rich Felker, et al. (see full `musl` notice in Section 4 below)
- **Rust Standard Library (`core`, `alloc`, `std`, `compiler_builtins`)** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/rust>
  - Copyright (c) The Rust Project Contributors

---

## 3. Compiled Rust & Native Crate Inventory

- **`adler2` 2.0.1** (`0BSD OR MIT OR Apache-2.0`) — <https://github.com/oyvindln/adler2>
  - Copyright (c) 2016 Jonas Schievink, Oyvind Ln
- **`aead` 0.5.2** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/traits>
  - Copyright (c) 2019 The RustCrypto Project Developers
  - Copyright (c) 2019 MobileCoin, LLC
- **`aes` 0.8.4** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/block-ciphers>
  - Copyright (c) 2018 Artyom Pavlov
- **`aes-gcm` 0.10.3** (`Apache-2.0 OR MIT`) — <https://github.com/RustCrypto/AEADs>
  - Copyright (c) 2019 The RustCrypto Project Developers
- **`anstyle` 1.0.15** (`MIT OR Apache-2.0`) — <https://github.com/rust-cli/anstyle>
  - Copyright (c) Individual contributors
- **`arc-swap` 1.9.5** (`MIT OR Apache-2.0`) — <https://github.com/vorner/arc-swap>
  - Copyright (c) 2017 arc-swap developers
- **`array-const-fn-init` 0.1.1** (`MIT OR Apache-2.0`) — <https://github.com/haraldh/array-const-fn-init>
  - Copyright (c) 2016 - 2018 Red Hat, Inc.
- **`asn1-rs` 0.7.2** (`MIT OR Apache-2.0`) — <https://github.com/rusticata/asn1-rs>
  - Copyright (c) 2020-2026 Pierre Chifflier
- **`atomic-waker` 1.1.2** (`Apache-2.0 OR MIT`) — <https://github.com/smol-rs/atomic-waker>
  - Copyright (c) 2016 Alex Crichton
  - Copyright (c) 2017 The Tokio Authors
- **`aws-lc-rs` 1.19.0** (`ISC AND (Apache-2.0 OR ISC)`) — <https://github.com/aws/aws-lc-rs>
  - Copyright Amazon.com, Inc. or its affiliates.
- **`aws-lc-sys` 0.47.0** (`ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)`) — <https://github.com/aws/aws-lc-rs>
  - Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
  - Copyright (c) 2014-2024 Google Inc.
  - Copyright (c) 2025-2026 Google Inc.
  - Copyright (c) 1998-2011 The OpenSSL Project. All rights reserved.
  - Copyright (c) 1995-1998 Eric Young (eay@cryptsoft.com). All rights reserved.
  - Copyright (c) The mlkem-native project authors.
  - Copyright (c) The mldsa-native project authors.
  - Copyright (c) 2015-2020 the fiat-crypto authors.
- **`base64` 0.22.1** (`MIT OR Apache-2.0`) — <https://github.com/marshallpierce/rust-base64>
  - Copyright (c) 2015 Alice Maz
- **`base64` 0.23.1** (`MIT OR Apache-2.0`) — <https://github.com/marshallpierce/rust-base64>
  - Copyright (c) 2025 Alice Maz, Marshall Pierce
- **`block-buffer` 0.10.4** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/utils>
  - Copyright (c) 2018-2019 The RustCrypto Project Developers
- **`block-buffer` 0.12.2** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/utils>
  - Copyright (c) 2018-2025 The RustCrypto Project Developers
- **`bytes` 1.12.2** (`MIT`) — <https://github.com/tokio-rs/bytes>
  - Copyright (c) 2018 Carl Lerche
- **`cfg-if` 1.0.5** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/cfg-if>
  - Copyright (c) 2014 Alex Crichton
- **`chacha20` 0.10.2** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/stream-ciphers>
  - Copyright (c) 2019-2026 The RustCrypto Project Developers
- **`cipher` 0.4.4** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/traits>
  - Copyright (c) 2016-2020 RustCrypto Developers
- **`clap` 4.6.10** (`MIT OR Apache-2.0`) — <https://github.com/clap-rs/clap>
  - Copyright (c) Individual contributors
- **`clap_builder` 4.6.10** (`MIT OR Apache-2.0`) — <https://github.com/clap-rs/clap>
  - Copyright (c) Individual contributors
- **`clap_lex` 1.1.2** (`MIT OR Apache-2.0`) — <https://github.com/clap-rs/clap>
  - Copyright (c) Individual contributors
- **`const-oid` 0.10.3** (`Apache-2.0 OR MIT`) — <https://github.com/RustCrypto/formats>
  - Copyright (c) 2020-2026 The RustCrypto Project Developers
- **`cpufeatures` 0.2.17** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/utils>
  - Copyright (c) 2020-2025 The RustCrypto Project Developers
- **`cpufeatures` 0.3.2** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/utils>
  - Copyright (c) 2020-2026 The RustCrypto Project Developers
- **`crc32fast` 1.5.6** (`MIT OR Apache-2.0`) — <https://github.com/srijs/rust-crc32fast>
  - Copyright (c) 2018 Sam Rijs, Alex Crichton
- **`critical-section` 1.2.0** (`MIT OR Apache-2.0`) — <https://github.com/rust-embedded/critical-section>
  - Copyright (c) 2022 The critical-section authors
- **`crossbeam-channel` 0.5.17** (`MIT OR Apache-2.0`) — <https://github.com/crossbeam-rs/crossbeam>
  - Copyright (c) 2019 The Crossbeam Project Developers
  - Copyright (c) 2009 The Go Authors. All rights reserved.
- **`crossbeam-epoch` 0.9.21** (`MIT OR Apache-2.0`) — <https://github.com/crossbeam-rs/crossbeam>
  - Copyright (c) 2019 The Crossbeam Project Developers
- **`crossbeam-utils` 0.8.23** (`MIT OR Apache-2.0`) — <https://github.com/crossbeam-rs/crossbeam>
  - Copyright (c) 2019 The Crossbeam Project Developers
- **`crypto-common` 0.1.7** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/traits>
  - Copyright (c) 2021 RustCrypto Developers
- **`crypto-common` 0.2.2** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/traits>
  - Copyright (c) 2021-2026 RustCrypto Developers
- **`ctr` 0.9.2** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/block-modes>
  - Copyright (c) 2018-2022 RustCrypto Developers
  - Copyright (c) 2018 Artyom Pavlov
- **`dashmap` 6.2.1** (`MIT`) — <https://github.com/xacrimon/dashmap>
  - Copyright (c) 2019 Acrimon
- **`data-encoding` 2.11.1** (`MIT`) — <https://github.com/ia0/data-encoding>
  - Copyright (c) 2015-2020 Julien Cretin
  - Copyright (c) 2017-2020 Google Inc.
- **`der-parser` 10.0.0** (`MIT OR Apache-2.0`) — <https://github.com/rusticata/der-parser>
  - Copyright (c) 2017-2026 Pierre Chifflier
- **`deranged` 0.5.9** (`MIT OR Apache-2.0`) — <https://github.com/jhpratt/deranged>
  - Copyright (c) 2024 Jacob Pratt et al.
- **`digest` 0.10.7** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/traits>
  - Copyright (c) 2017 Artyom Pavlov
- **`digest` 0.11.3** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/traits>
  - Copyright (c) 2017-2025 RustCrypto Developers
  - Copyright (c) 2017 Artyom Pavlov
- **`either` 1.19.0** (`MIT OR Apache-2.0`) — <https://github.com/rayon-rs/either>
  - Copyright (c) 2015
- **`email-encoding` 0.4.4** (`MIT`) — <https://github.com/lettre/lettre>
  - Copyright (c) 2014 Alexis Mousset & Lettre Contributors
- **`email_address` 0.3.1** (`MIT`) — <https://github.com/johnstonskj/rust-email_address>
  - Copyright (c) Simon Johnston
- **`equivalent` 1.0.3** (`Apache-2.0 OR MIT`) — <https://github.com/indexmap-rs/equivalent>
  - Copyright (c) 2016--2023
- **`errno` 0.3.15** (`MIT OR Apache-2.0`) — <https://github.com/lambda-fairy/rust-errno>
  - Copyright (c) 2014 Chris Wong
- **`flate2` 1.2.0** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/flate2-rs>
  - Copyright (c) 2014 Alex Crichton, Josh Triplett
- **`fnv` 1.0.7** (`Apache-2.0 / MIT`) — <https://github.com/servo/rust-fnv>
  - Copyright (c) 2017 Contributors
- **`form_urlencoded` 1.2.3** (`MIT OR Apache-2.0`) — <https://github.com/servo/rust-url>
  - Copyright (c) 2013-2016 The rust-url developers
- **`futures-channel` 0.3.34** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/futures-rs>
  - Copyright (c) 2016 Alex Crichton
  - Copyright (c) 2017 The Tokio Authors
- **`futures-core` 0.3.34** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/futures-rs>
  - Copyright (c) 2016 Alex Crichton
  - Copyright (c) 2017 The Tokio Authors
- **`futures-io` 0.3.34** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/futures-rs>
  - Copyright (c) 2016 Alex Crichton
  - Copyright (c) 2017 The Tokio Authors
- **`futures-sink` 0.3.34** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/futures-rs>
  - Copyright (c) 2016 Alex Crichton
  - Copyright (c) 2017 The Tokio Authors
- **`futures-task` 0.3.34** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/futures-rs>
  - Copyright (c) 2016 Alex Crichton
  - Copyright (c) 2017 The Tokio Authors
- **`futures-util` 0.3.34** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/futures-rs>
  - Copyright (c) 2016 Alex Crichton
  - Copyright (c) 2017 The Tokio Authors
- **`generic-array` 0.14.7** (`MIT`) — <https://github.com/fizyk20/generic-array.git>
  - Copyright (c) 2015 Bartłomiej Kamiński
- **`getrandom` 0.2.17** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/getrandom>
  - Copyright (c) 2018-2024 The rust-random Project Developers
  - Copyright (c) 2014 The Rust Project Developers
- **`getrandom` 0.3.4** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/getrandom>
  - Copyright (c) 2018-2025 The rust-random Project Developers
  - Copyright (c) 2014 The Rust Project Developers
- **`getrandom` 0.4.4** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/getrandom>
  - Copyright (c) 2018-2026 The rust-random Project Developers
  - Copyright (c) 2014 The Rust Project Developers
- **`ghash` 0.5.1** (`Apache-2.0 OR MIT`) — <https://github.com/RustCrypto/universal-hashes>
  - Copyright (c) 2019 RustCrypto Developers
- **`h2` 0.4.21** (`MIT`) — <https://github.com/hyperium/h2>
  - Copyright (c) 2017 h2 authors
- **`hashbrown` 0.14.5** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/hashbrown>
  - Copyright (c) 2016 Amanieu d'Antras
- **`hashbrown` 0.17.2** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/hashbrown>
  - Copyright (c) 2016 Amanieu d'Antras
- **`hickory-net` 0.26.4** (`MIT OR Apache-2.0`) — <https://github.com/hickory-dns/hickory-dns>
  - Copyright (c) 2015 The Hickory DNS Developers
  - Copyright (c) 2017 Google LLC.
- **`hickory-proto` 0.26.4** (`MIT OR Apache-2.0`) — <https://github.com/hickory-dns/hickory-dns>
  - Copyright (c) 2015 The Hickory DNS Developers
  - Copyright (c) 2017 Google LLC.
- **`hickory-resolver` 0.26.4** (`MIT OR Apache-2.0`) — <https://github.com/hickory-dns/hickory-dns>
  - Copyright (c) 2015 The Hickory DNS Developers
  - Copyright (c) 2017 Google LLC.
- **`hkdf` 0.12.4** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/KDFs/>
  - Copyright (c) 2015-2018 Vlad Filippov
  - Copyright (c) 2018-2021 RustCrypto Developers
- **`hmac` 0.12.1** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/MACs>
  - Copyright (c) 2017 Artyom Pavlov
- **`hostname` 0.4.2** (`MIT`) — <https://github.com/svartalf/hostname>
  - Copyright (c) 2016 fengcen, svartalf
- **`http` 1.6.0** (`MIT OR Apache-2.0`) — <https://github.com/hyperium/http>
  - Copyright 2017 http-rs authors
  - Copyright (c) 2017 http-rs authors
- **`http-body` 1.1.0** (`MIT`) — <https://github.com/hyperium/http-body>
  - Copyright (c) 2019-2026 Sean McArthur & Hyper Contributors
- **`http-body-util` 0.1.5** (`MIT`) — <https://github.com/hyperium/http-body>
  - Copyright (c) 2019-2026 Sean McArthur & Hyper Contributors
- **`httparse` 1.10.1** (`MIT OR Apache-2.0`) — <https://github.com/seanmonstar/httparse>
  - Copyright (c) 2015-2025 Sean McArthur
- **`httpdate` 1.0.3** (`MIT OR Apache-2.0`) — <https://github.com/pyfisch/httpdate>
  - Copyright (c) 2016 Pyfisch
- **`hybrid-array` 0.4.16** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/hybrid-array>
  - Copyright (c) 2022-2026 The RustCrypto Project Developers
- **`hyper` 1.13.1** (`MIT`) — <https://github.com/hyperium/hyper>
  - Copyright (c) 2014-2026 Sean McArthur
- **`hyper-rustls` 0.27.10** (`Apache-2.0 OR ISC OR MIT`) — <https://github.com/rustls/hyper-rustls>
  - Copyright (c) 2016, Joseph Birr-Pixton <jpixton@gmail.com>
  - Copyright (c) 2016 Joseph Birr-Pixton <jpixton@gmail.com>
- **`hyper-util` 0.1.22** (`MIT`) — <https://github.com/hyperium/hyper-util>
  - Copyright (c) 2023-2025 Sean McArthur
- **`icu_collections` 2.4.0** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`icu_locale_core` 2.4.0** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`icu_normalizer` 2.4.0** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`icu_normalizer_data` 2.4.0** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`icu_properties` 2.4.0** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`icu_properties_data` 2.4.0** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`icu_provider` 2.4.0** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`idna` 1.1.0** (`MIT OR Apache-2.0`) — <https://github.com/servo/rust-url/>
  - Copyright (c) 2013-2025 The rust-url developers
- **`idna_adapter` 1.2.2** (`Apache-2.0 OR MIT`) — <https://github.com/hsivonen/idna_adapter>
  - Copyright (c) The rust-url developers
- **`indexmap` 2.14.2** (`Apache-2.0 OR MIT`) — <https://github.com/indexmap-rs/indexmap>
  - Copyright (c) 2016--2017
- **`inout` 0.1.4** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/utils>
  - Copyright (c) 2022 The RustCrypto Project Developers
  - Copyright (c) 2022 Artyom Pavlov
- **`instant-acme` 0.8.6** (`Apache-2.0`) — <https://github.com/djc/instant-acme>
  - Copyright (c) 2022 Dirkjan Ochtman & instant-acme contributors
- **`ipnet` 2.12.3** (`MIT OR Apache-2.0`) — <https://github.com/krisprice/ipnet>
  - Copyright 2017 Juniper Networks, Inc.
- **`ipnetwork` 0.21.1** (`MIT OR Apache-2.0`) — <https://github.com/achanda/ipnetwork>
  - Copyright 2020 Developers of the ipnetwork project
- **`itoa` 1.0.19** (`MIT OR Apache-2.0`) — <https://github.com/dtolnay/itoa>
  - Copyright (c) David Tolnay <dtolnay@gmail.com>
- **`lettre` 0.11.27** (`MIT`) — <https://github.com/lettre/lettre>
  - Copyright (c) 2014 Alexis Mousset & Lettre Contributors
- **`libc` 0.2.191** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/libc>
  - Copyright (c) The Rust Project Developers
- **`libmimalloc-sys` 0.1.49** (`MIT`) — <https://github.com/purpleprotocol/mimalloc_rust/tree/master/libmimalloc-sys>
  - Copyright 2019 Octavian Oncescu
  - Copyright (c) 2018-2025 Microsoft Corporation, Daan Leijen
- **`litemap` 0.8.3** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`lock_api` 0.4.14** (`MIT OR Apache-2.0`) — <https://github.com/Amanieu/parking_lot>
  - Copyright (c) 2016 The Rust Project Developers
- **`log` 0.4.35** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/log>
  - Copyright (c) 2014 The Rust Project Developers
- **`maxminddb` 0.33.0** (`ISC`) — <https://github.com/oschwald/maxminddb-rust>
  - Copyright (c) 2015, Gregory J. Oschwald <oschwald@gmail.com>
- **`memchr` 2.8.4** (`Unlicense OR MIT`) — <https://github.com/BurntSushi/memchr>
  - Copyright (c) 2015 Andrew Gallant
- **`mimalloc` 0.1.52** (`MIT`) — <https://github.com/purpleprotocol/mimalloc_rust>
  - Copyright 2019 Octavian Oncescu
- **`mime` 0.3.18** (`MIT OR Apache-2.0`) — <https://github.com/hyperium/mime>
  - Copyright (c) 2014 Sean McArthur
- **`mime_guess` 2.0.5** (`MIT`) — <https://github.com/abonander/mime_guess>
  - Copyright (c) 2015 Austin Bonander
- **`miniz_oxide` 0.9.1** (`MIT OR Zlib OR Apache-2.0`) — <https://github.com/Frommi/miniz_oxide>
  - Copyright (c) 2017-2024oyvindln, Frommi, Rich Geldreich
- **`mio` 1.2.5** (`MIT`) — <https://github.com/tokio-rs/mio>
  - Copyright (c) 2014 Carl Lerche and other MIO contributors
- **`moka` 0.12.16** (`(MIT OR Apache-2.0) AND Apache-2.0`) — <https://github.com/moka-rs/moka>
  - Copyright 2020 - 2026 Tatsuya Kawano
  - Copyright (c) 2020 - 2026 Tatsuya Kawano
- **`num-conv` 0.2.2** (`MIT OR Apache-2.0`) — <https://github.com/jhpratt/num-conv>
  - Copyright (c) Jacob Pratt
- **`num-traits` 0.2.19** (`MIT OR Apache-2.0`) — <https://github.com/rust-num/num-traits>
  - Copyright (c) 2014 The Rust Project Developers
- **`once_cell` 1.21.4** (`MIT OR Apache-2.0`) — <https://github.com/matklad/once_cell>
  - Copyright (c) Aleksey Kladov <aleksey.kladov@gmail.com>
- **`oid-registry` 0.8.1** (`MIT OR Apache-2.0`) — <https://github.com/rusticata/oid-registry>
  - Copyright (c) 2019-2026 Pierre Chifflier
- **`opaque-debug` 0.3.1** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/utils>
  - Copyright (c) 2018-2024 The RustCrypto Project Developers
- **`openssl-probe` 0.2.2** (`MIT OR Apache-2.0`) — <https://github.com/rustls/openssl-probe>
  - Copyright (c) 2014 Alex Crichton
- **`parking_lot` 0.12.5** (`MIT OR Apache-2.0`) — <https://github.com/Amanieu/parking_lot>
  - Copyright (c) 2016 The Rust Project Developers
- **`parking_lot_core` 0.9.12** (`MIT OR Apache-2.0`) — <https://github.com/Amanieu/parking_lot>
  - Copyright (c) 2016 The Rust Project Developers
- **`pem` 4.0.0** (`MIT`) — <https://github.com/jcreekmore/pem-rs>
  - Copyright (c) 2016 Jonathan Creekmore
- **`percent-encoding` 2.3.2** (`MIT OR Apache-2.0`) — <https://github.com/servo/rust-url/>
  - Copyright (c) 2013-2025 The rust-url developers
- **`pin-project-lite` 0.2.19** (`Apache-2.0 OR MIT`) — <https://github.com/taiki-e/pin-project-lite>
- **`polyval` 0.6.2** (`Apache-2.0 OR MIT`) — <https://github.com/RustCrypto/universal-hashes>
  - Copyright (c) 2019-2023 RustCrypto Developers
- **`portable-atomic` 1.15.0** (`Apache-2.0 OR MIT`) — <https://github.com/taiki-e/portable-atomic>
- **`potential_utf` 0.1.6** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`powerfmt` 0.2.1** (`MIT OR Apache-2.0`) — <https://github.com/jhpratt/powerfmt>
  - Copyright (c) 2023 Jacob Pratt et al.
- **`ppv-lite86` 0.2.21** (`MIT OR Apache-2.0`) — <https://github.com/cryptocorrosion/cryptocorrosion>
  - Copyright 2019 The CryptoCorrosion Contributors
  - Copyright (c) 2019 The CryptoCorrosion Contributors
- **`prefix-trie` 0.10.2** (`MIT OR Apache-2.0`) — <https://github.com/tiborschneider/prefix-trie>
  - Copyright 2017 Juniper Networks, Inc.
  - Copyright 2022 Tibor Schneider
- **`quoted_printable` 0.5.2** (`0BSD`) — <https://github.com/staktrace/quoted-printable>
  - Copyright (c) Kartikaya Gupta
- **`rand` 0.10.5** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/rand>
  - Copyright 2018 Developers of the Rand project
  - Copyright (c) 2014 The Rust Project Developers
- **`rand` 0.9.5** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/rand>
  - Copyright 2018 Developers of the Rand project
  - Copyright (c) 2014 The Rust Project Developers
- **`rand_chacha` 0.9.0** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/rand>
  - Copyright 2018 Developers of the Rand project
  - Copyright (c) 2014 The Rust Project Developers
- **`rand_core` 0.10.1** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/rand_core>
  - Copyright (c) 2018-2026 The Rand Project Developers
- **`rand_core` 0.6.4** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/rand>
  - Copyright 2018 Developers of the Rand project
  - Copyright (c) 2014 The Rust Project Developers
- **`rand_core` 0.9.5** (`MIT OR Apache-2.0`) — <https://github.com/rust-random/rand>
  - Copyright 2018 Developers of the Rand project
  - Copyright (c) 2014 The Rust Project Developers
- **`rcgen` 0.14.12** (`MIT OR Apache-2.0`) — <https://github.com/rustls/rcgen>
  - Copyright (c) 2019-2026 est31 <MTest31@outlook.com> and contributors
- **`resolv-conf` 0.7.6** (`MIT OR Apache-2.0`) — <https://github.com/hickory-dns/resolv-conf>
  - Copyright (c) 2015-2016 The resolv-conf Developers
- **`rust-embed` 8.14.0** (`MIT`) — <https://pyrossh.dev/repos/rust-embed>
  - Copyright (c) 2018 pyros2097
- **`rust-embed-utils` 8.14.0** (`MIT`) — <https://pyrossh.dev/repos/rust-embed>
  - Copyright (c) 2018 pyros2097
- **`rustls` 0.23.48** (`Apache-2.0 OR ISC OR MIT`) — <https://github.com/rustls/rustls>
  - Copyright (c) 2016, Joseph Birr-Pixton <jpixton@gmail.com>
  - Copyright (c) 2016 Joseph Birr-Pixton <jpixton@gmail.com>
- **`rustls-native-certs` 0.8.5** (`Apache-2.0 OR ISC OR MIT`) — <https://github.com/rustls/rustls-native-certs>
  - Copyright (c) 2016, Joseph Birr-Pixton <jpixton@gmail.com>
  - Copyright (c) 2016 Joseph Birr-Pixton <jpixton@gmail.com>
- **`rustls-pki-types` 1.16.0** (`MIT OR Apache-2.0`) — <https://github.com/rustls/pki-types>
  - Copyright 2023 Dirkjan Ochtman
  - Copyright (c) 2023 Dirkjan Ochtman <dirkjan@ochtman.nl>
- **`rustls-platform-verifier` 0.7.1** (`MIT OR Apache-2.0`) — <https://github.com/rustls/rustls-platform-verifier>
  - Copyright (c) 2023 Rustls Contributors
- **`rustls-webpki` 0.103.17** (`ISC`) — <https://github.com/rustls/webpki>
  - Copyright 2015 Brian Smith.
- **`same-file` 1.0.6** (`Unlicense/MIT`) — <https://github.com/BurntSushi/same-file>
  - Copyright (c) 2017 Andrew Gallant
- **`scopeguard` 1.2.0** (`MIT OR Apache-2.0`) — <https://github.com/bluss/scopeguard>
  - Copyright (c) 2016-2019 Ulrik Sverdrup "bluss" and scopeguard developers
- **`serde` 1.0.230** (`MIT OR Apache-2.0`) — <https://github.com/serde-rs/serde>
  - Copyright (c) Erick Tryzelaar <erick.tryzelaar@gmail.com>, David Tolnay <dtolnay@gmail.com>
- **`serde_core` 1.0.230** (`MIT OR Apache-2.0`) — <https://github.com/serde-rs/serde>
  - Copyright (c) Erick Tryzelaar <erick.tryzelaar@gmail.com>, David Tolnay <dtolnay@gmail.com>
- **`serde_json` 1.0.157** (`MIT OR Apache-2.0`) — <https://github.com/serde-rs/json>
- **`serde_spanned` 0.6.9** (`MIT OR Apache-2.0`) — <https://github.com/toml-rs/toml>
  - Copyright (c) Individual contributors
- **`sha2` 0.10.9** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/hashes>
  - Copyright (c) 2006-2009 Graydon Hoare
  - Copyright (c) 2009-2013 Mozilla Foundation
  - Copyright (c) 2016 Artyom Pavlov
- **`sha2` 0.11.3** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/hashes>
  - Copyright (c) 2016-2026 The RustCrypto Project Developers
  - Copyright (c) 2016 Artyom Pavlov
  - Copyright (c) 2009-2013 Mozilla Foundation
  - Copyright (c) 2006-2009 Graydon Hoare
- **`signal-hook-registry` 1.4.9** (`MIT OR Apache-2.0`) — <https://github.com/vorner/signal-hook>
  - Copyright (c) 2017 tokio-jsonrpc developers
- **`simd-adler32` 0.3.10** (`MIT`) — <https://github.com/mcountryman/simd-adler32>
  - Copyright (c) 2020 Marvin Countryman
- **`slab` 0.4.12** (`MIT`) — <https://github.com/tokio-rs/slab>
  - Copyright (c) 2019 Carl Lerche
- **`smallvec` 1.16.6** (`MIT OR Apache-2.0`) — <https://github.com/smallvec/smallvec>
  - Copyright (c) 2018 The Servo Project Developers
- **`socket2` 0.6.5** (`MIT OR Apache-2.0`) — <https://github.com/rust-lang/socket2>
  - Copyright (c) 2014 Alex Crichton
- **`stable_deref_trait` 1.2.1** (`MIT OR Apache-2.0`) — <https://github.com/storyyeller/stable_deref_trait>
  - Copyright (c) 2017 Robert Grosse
- **`strsim` 0.11.1** (`MIT`) — <https://github.com/rapidfuzz/strsim-rs>
  - Copyright (c) 2015 Danny Guo
- **`subtle` 2.6.1** (`BSD-3-Clause`) — <https://github.com/dalek-cryptography/subtle>
  - Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence. All rights reserved.
  - Copyright (c) 2016-2024 Isis Agora Lovecruft. All rights reserved.
- **`sync_wrapper` 1.0.3** (`Apache-2.0`) — <https://github.com/Actyx/sync_wrapper>
  - Copyright (c) Actyx AG <developer@actyx.io>
- **`tagptr` 0.2.0** (`MIT/Apache-2.0`) — <https://github.com/oliver-giersch/tagptr.git>
  - Copyright 2021 Oliver Giersch
  - Copyright (c) 2021 Oliver Giersch
- **`thiserror` 2.0.21** (`MIT OR Apache-2.0`) — <https://github.com/dtolnay/thiserror>
  - Copyright (c) David Tolnay <dtolnay@gmail.com>
- **`time` 0.3.55** (`MIT OR Apache-2.0`) — <https://github.com/time-rs/time>
  - Copyright (c) Jacob Pratt et al.
- **`time-core` 0.1.9** (`MIT OR Apache-2.0`) — <https://github.com/time-rs/time>
  - Copyright (c) Jacob Pratt et al.
- **`tinystr` 0.8.5** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`tinyvec` 1.13.3** (`Zlib OR Apache-2.0 OR MIT`) — <https://github.com/Lokathor/tinyvec>
  - Copyright (c) 2019 Daniel "Lokathor" Gee.
- **`tokio` 1.54.1** (`MIT`) — <https://github.com/tokio-rs/tokio>
  - Copyright (c) Tokio Contributors
- **`tokio-rustls` 0.26.6** (`MIT OR Apache-2.0`) — <https://github.com/rustls/tokio-rustls>
  - Copyright 2017 quininer kel
  - Copyright (c) 2017 quininer kel
- **`tokio-util` 0.7.20** (`MIT`) — <https://github.com/tokio-rs/tokio>
  - Copyright (c) Tokio Contributors
- **`toml` 0.8.23** (`MIT OR Apache-2.0`) — <https://github.com/toml-rs/toml>
  - Copyright (c) Individual contributors
- **`toml_datetime` 0.6.11** (`MIT OR Apache-2.0`) — <https://github.com/toml-rs/toml>
  - Copyright (c) Individual contributors
- **`toml_edit` 0.22.27** (`MIT OR Apache-2.0`) — <https://github.com/toml-rs/toml>
  - Copyright (c) Individual contributors
- **`toml_write` 0.1.2** (`MIT OR Apache-2.0`) — <https://github.com/toml-rs/toml>
  - Copyright (c) Individual contributors
- **`tower-service` 0.3.3** (`MIT`) — <https://github.com/tower-rs/tower>
  - Copyright (c) 2019 Tower Contributors
- **`tracing` 0.1.44** (`MIT`) — <https://github.com/tokio-rs/tracing>
  - Copyright (c) 2019 Tokio Contributors
- **`tracing-core` 0.1.36** (`MIT`) — <https://github.com/tokio-rs/tracing>
  - Copyright (c) 2019 Tokio Contributors
  - Copyright (c) 2014 Mathijs van de Nes
- **`try-lock` 0.2.5** (`MIT`) — <https://github.com/seanmonstar/try-lock>
  - Copyright (c) 2018-2023 Sean McArthur
  - Copyright (c) 2016 Alex Crichton
- **`typenum` 1.20.1** (`MIT OR Apache-2.0`) — <https://github.com/paholg/typenum>
  - Copyright 2014 Paho Lurie-Gregg
  - Copyright (c) 2014 Paho Lurie-Gregg
- **`unicase` 2.10.0** (`MIT OR Apache-2.0`) — <https://github.com/seanmonstar/unicase>
  - Copyright (c) 2014-2026 Sean McArthur
- **`universal-hash` 0.5.1** (`MIT OR Apache-2.0`) — <https://github.com/RustCrypto/traits>
  - Copyright (c) 2019-2020 RustCrypto Developers
- **`untrusted` 0.7.1** (`ISC`) — <https://github.com/briansmith/untrusted>
  - Copyright (c) Brian Smith <brian@briansmith.org>
- **`untrusted` 0.9.0** (`ISC`) — <https://github.com/briansmith/untrusted>
  - Copyright (c) Brian Smith <brian@briansmith.org>
- **`url` 2.5.9** (`MIT OR Apache-2.0`) — <https://github.com/servo/rust-url>
  - Copyright (c) 2013-2025 The rust-url developers
- **`utf8_iter` 1.1.0** (`Apache-2.0 OR MIT`) — <https://github.com/hsivonen/utf8_iter>
  - Copyright (c) Henri Sivonen <hsivonen@hsivonen.fi>
- **`utf_types` 1.0.0** (`Apache-2.0 OR MIT`) — <https://github.com/hsivonen/utf_types>
  - Copyright (c) Henri Sivonen <hsivonen@hsivonen.fi>
- **`uuid` 1.29.3** (`Apache-2.0 OR MIT`) — <https://github.com/uuid-rs/uuid>
  - Copyright (c) 2014 The Rust Project Developers
  - Copyright (c) 2018 Ashley Mannix, Christopher Armstrong, Dylan DPC, Hunar Roop Kahlon
- **`walkdir` 2.5.1** (`Unlicense/MIT`) — <https://github.com/BurntSushi/walkdir>
  - Copyright (c) 2015 Andrew Gallant
- **`want` 0.3.2** (`MIT`) — <https://github.com/seanmonstar/want>
  - Copyright (c) 2018-2019 Sean McArthur
- **`winnow` 0.7.15** (`MIT`) — <https://github.com/winnow-rs/winnow>
- **`writeable` 0.6.4** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`x509-parser` 0.18.1** (`MIT OR Apache-2.0`) — <https://github.com/rusticata/x509-parser>
  - Copyright (c) 2017-2026 Pierre Chifflier
- **`yasna` 0.6.0** (`MIT OR Apache-2.0`) — <https://github.com/qnighy/yasna.rs>
  - Copyright (c) 2016 Masaki Hara
- **`yoke` 0.8.4** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`zerocopy` 0.8.66** (`BSD-2-Clause OR Apache-2.0 OR MIT`) — <https://github.com/google/zerocopy>
  - Copyright 2023 The Fuchsia Authors
  - Copyright 2019 The Fuchsia Authors.
- **`zerofrom` 0.1.8** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`zeroize` 1.9.2** (`Apache-2.0 OR MIT`) — <https://github.com/RustCrypto/utils>
  - Copyright (c) 2018-2026 The RustCrypto Project Developers
- **`zerotrie` 0.2.5** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`zerovec` 0.11.9** (`Unicode-3.0`) — <https://github.com/unicode-org/icu4x>
  - Copyright © 2020-2024 Unicode, Inc.
- **`zmij` 1.0.23** (`MIT`) — <https://github.com/dtolnay/zmij>
  - Copyright (c) David Tolnay <dtolnay@gmail.com>

---

## 4. Upstream `NOTICE` & Native Library Disclosures

### `musl` C Standard Library — `COPYRIGHT`

```text
musl as a whole is licensed under the following standard MIT license:

----------------------------------------------------------------------
Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
----------------------------------------------------------------------

Authors/contributors include:

A. Wilcox
Ada Worcester
Alex Dowad
Alex Suykov
Alexander Monakov
Andre McCurdy
Andrew Kelley
Anthony G. Basile
Aric Belsito
Arvid Picciani
Bartosz Brachaczek
Benjamin Peterson
Bobby Bingham
Boris Brezillon
Brent Cook
Chris Spiegel
Clément Vasseur
Daniel Micay
Daniel Sabogal
Daurnimator
David Carlier
David Edelsohn
Denys Vlasenko
Dmitry Ivanov
Dmitry V. Levin
Drew DeVault
Emil Renner Berthing
Fangrui Song
Felix Fietkau
Felix Janda
Gianluca Anzolin
Hauke Mehrtens
He X
Hiltjo Posthuma
Isaac Dunham
Jaydeep Patil
Jens Gustedt
Jeremy Huntwork
Jo-Philipp Wich
Joakim Sindholt
John Spencer
Julien Ramseier
Justin Cormack
Kaarle Ritvanen
Khem Raj
Kylie McClain
Leah Neukirchen
Luca Barbato
Luka Perkov
M Farkas-Dyck (Strake)
Mahesh Bodapati
Markus Wichmann
Masanori Ogino
Michael Clark
Michael Forney
Mikhail Kremnyov
Natanael Copa
Nicholas J. Kain
orc
Pascal Cuoq
Patrick Oppenlander
Petr Hosek
Petr Skocik
Pierre Carrier
Reini Urban
Rich Felker
Richard Pennington
Ryan Fairfax
Samuel Holland
Segev Finer
Shiz
sin
Solar Designer
Stefan Kristiansson
Stefan O'Rear
Szabolcs Nagy
Timo Teräs
Trutz Behn
Valentin Ochs
Will Dietz
William Haddon
William Pitcock

Portions of this software are derived from third-party works licensed
under terms compatible with the above MIT license:

The TRE regular expression implementation (src/regex/reg* and
src/regex/tre*) is Copyright © 2001-2008 Ville Laurikari and licensed
under a 2-clause BSD license (license text in the source files). The
included version has been heavily modified by Rich Felker in 2012, in
the interests of size, simplicity, and namespace cleanliness.

Much of the math library code (src/math/* and src/complex/*) is
Copyright © 1993,2004 Sun Microsystems or
Copyright © 2003-2011 David Schultz or
Copyright © 2003-2009 Steven G. Kargl or
Copyright © 2003-2009 Bruce D. Evans or
Copyright © 2008 Stephen L. Moshier or
Copyright © 2017-2018 Arm Limited
and labelled as such in comments in the individual source files. All
have been licensed under extremely permissive terms.

The ARM memcpy code (src/string/arm/memcpy.S) is Copyright © 2008
The Android Open Source Project and is licensed under a two-clause BSD
license. It was taken from Bionic libc, used on Android.

The AArch64 memcpy and memset code (src/string/aarch64/*) are
Copyright © 1999-2019, Arm Limited.

The implementation of DES for crypt (src/crypt/crypt_des.c) is
Copyright © 1994 David Burren. It is licensed under a BSD license.

The implementation of blowfish crypt (src/crypt/crypt_blowfish.c) was
originally written by Solar Designer and placed into the public
domain. The code also comes with a fallback permissive license for use
in jurisdictions that may not recognize the public domain.

The smoothsort implementation (src/stdlib/qsort.c) is Copyright © 2011
Valentin Ochs and is licensed under an MIT-style license.

The x86_64 port was written by Nicholas J. Kain and is licensed under
the standard MIT terms.

The mips and microblaze ports were originally written by Richard
Pennington for use in the ellcc project. The original code was adapted
by Rich Felker for build system and code conventions during upstream
integration. It is licensed under the standard MIT terms.

The mips64 port was contributed by Imagination Technologies and is
licensed under the standard MIT terms.

The powerpc port was also originally written by Richard Pennington,
and later supplemented and integrated by John Spencer. It is licensed
under the standard MIT terms.

All other files which have no copyright comments are original works
produced specifically for use as part of this library, written either
by Rich Felker, the main author of the library, or by one or more
contibutors listed above. Details on authorship of individual files
can be found in the git version control history of the project. The
omission of copyright and license comments in each file is in the
interest of source tree size.

In addition, permission is hereby granted for all public header files
(include/* and arch/*/bits/*) and crt files intended to be linked into
applications (crt/*, ldso/dlstart.c, and arch/*/crt_arch.h) to omit
the copyright notice and permission notice otherwise required by the
license, and to use these files without any requirement of
attribution. These files include substantial contributions from:

Bobby Bingham
John Spencer
Nicholas J. Kain
Rich Felker
Richard Pennington
Stefan Kristiansson
Szabolcs Nagy

all of whom have explicitly granted such permission.

This file previously contained text expressing a belief that most of
the files covered by the above exception were sufficiently trivial not
to be subject to copyright, resulting in confusion over whether it
negated the permissions granted in the license. In the spirit of
permissive licensing, and of not having licensing issues being an
obstacle to adoption, that text has been removed.

----------------------------------------------------------------------
Individual musl Source-File Copyright & License Headers
(as referenced by the upstream COPYRIGHT file above):

- src/regex/reg* & src/regex/tre* (BSD-2-Clause, full text in Section 5):
  Copyright (c) 2001-2009 Ville Laurikari <vl@iki.fi>
- src/string/aarch64/* (MIT, full text in Section 5):
  Copyright (c) 2012-2020, Arm Limited.
- src/string/arm/memcpy.S (BSD-2-Clause, full text in Section 5):
  Copyright (C) 2008 The Android Open Source Project
- src/math/* & src/complex/* (SunPro / BSD-2-Clause / ISC / MIT):
  Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
  Copyright 2004 Sun Microsystems, Inc.  All Rights Reserved.
  Developed at SunPro, a Sun Microsystems, Inc. business.
  Permission to use, copy, modify, and distribute this
  software is freely granted, provided that this notice
  is preserved.
  Copyright (c) 2005 Bruce D. Evans and Steven G. Kargl
  Copyright (c) 2005-2008 David Schultz <das@FreeBSD.ORG>
  Copyright (c) 2005-2011 David Schultz <das@FreeBSD.ORG>
  Copyright (c) 2007 David Schultz <das@FreeBSD.ORG>
  Copyright (c) 2008 Stephen L. Moshier <steve@moshier.net>
  Copyright (c) 2008 Steven G. Kargl, David Schultz, Bruce D. Evans.
  Copyright (c) 2009-2011, Bruce D. Evans, Steven G. Kargl, David Schultz.
  Copyright (c) 2011 David Schultz <das@FreeBSD.ORG>
  Copyright (c) 2011 David Schultz
  Copyright (c) 2017-2018, Arm Limited.
  Copyright (c) 2018, Arm Limited.
- src/crypt/* (BSD-2-Clause / BSD-3-Clause / public-domain fallback):
  Copyright (c) 1994 David Burren
  Copyright (c) 2000,2002,2010,2012 Solar Designer
  Copyright (c) 1998-2014 Solar Designer
  Copyright (c) 2003 Poul-Henning Kamp
- src/stdlib/qsort.c & src/setjmp/* (MIT):
  Copyright (C) 2011 by Valentin Ochs
  Copyright 2011-2012 Nicholas J. Kain, licensed under standard MIT license
```

### `moka` 0.12.16 — `NOTICE`

```text
Additional Notices for Moka

The majority of the Moka library is dual-licensed under the MIT and Apache 2.0
licenses.

However, the following files are an exception and are licensed solely under
the Apache License 2.0:

- src/common/frequency_sketch.rs
- src/common/timer_wheel.rs

These files were ported from the Java Caffeine library and are not dual-licensed.

Please refer to the LICENSE-APACHE file for more details on the Apache License 2.0.
```

### `prefix-trie` 0.10.2 — `NOTICE-THIRD-PARTY.md`

```text
# Third party notices

1) Licence Notice for [RIPE Routing Information System (RIS) RAW Data](https://www.ripe.net/ris) data
--------------------------------------------------------------------------------------------
[Note: RIPE RIS Raw data is only used for benchmarking and not distributed]

The RIPE Routing Information Service (RIS) is a RIPE NCC service. With the help of network operators all over the world, RIS employs a globally distributed set of Remote Route Collectors (RRCs), typically located at Internet Exchange Points, to collect and store Internet routing data. Volunteers peer with the RRCs using the BGP protocol and RIS stores the update and withdraw messages. RIS data can be accessed via:

- RIPEstat, the “one-stop shop” for all available information about Internet number resources. RIPEstat uses individual widgets to display routing and other information;
- RIS Live, a real time BGP streaming API allowing server-side filtering of BGP messages by prefix or autonomous system;
- RIS Raw Data, available for each route collector, with state dumps and batches of updates made available periodically;
- RISwhois, that searches the latest RIS data for details of an IP address using a plaintext “whois”-style interface. It is useful when querying RIS data using scripts.
```

### `aws-lc-rs` 1.19.0 — `LICENSE`

```text
SPDX-License-Identifier: ISC AND (Apache-2.0 OR ISC)


Apache 2.0 license
-------------------------------------


                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS


ISC license
-------------------------------------


Copyright Amazon.com, Inc. or its affiliates.

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### `aws-lc-sys` 0.47.0 — `LICENSE`

```text
AWS Libcrypto (AWS-LC)

AWS-LC is a fork of BoringSSL, which is itself a fork of OpenSSL.
Content from these and other sources retains their original licensing,
as described below. New files from AWS-LC are made available under the Apache-2.0 license OR the ISC
license. These licenses are reproduced at the bottom of this file.

```
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0 OR ISC
```


================================================================================
BoringSSL
================================================================================

BoringSSL is a Google-maintained fork of OpenSSL. Historically, code
authored by Google for BoringSSL was licensed under the ISC License.
BoringSSL has since relicensed upstream to Apache License 2.0. Existing
AWS-LC code originating from BoringSSL retains its ISC license, while
newer code taken from BoringSSL is licensed under Apache License 2.0.

```
Copyright (c) 2014-2024 Google Inc.
SPDX-License-Identifier: ISC
```

Additional individual contributions to BoringSSL-derived code are
covered under the ISC license:

  - Brian Smith (Copyright 2016)
  - Robert Nagy (Copyright 2022)
  - Arm Ltd (Copyright 2020)

```
Copyright (c) 2025-2026 Google Inc.
SPDX-License-Identifier: Apache-2.0
```

================================================================================
OpenSSL
================================================================================

Code derived from the OpenSSL project is licensed under the
Apache License, Version 2.0.

```
Copyright (c) 1998-2011 The OpenSSL Project. All rights reserved.
SPDX-License-Identifier: Apache-2.0
```

Some OpenSSL-derived files also carry the original SSLeay copyright:

```
Copyright (c) 1995-1998 Eric Young (eay@cryptsoft.com). All rights reserved.
SPDX-License-Identifier: Apache-2.0
```

Portions of OpenSSL-derived code include contributions from:

  - Sun Microsystems, Inc. (Copyright 2002)
  - Nokia (Copyright 2005)
  - Intel Corporation (Copyright 2012-2021)

These contributions are covered under the Apache-2.0 license.

================================================================================
mlkem-native
================================================================================

Code from the mlkem-native project is licensed under Apache License 2.0 or MIT or ISC.

```
Copyright (c) The mlkem-native project authors.
SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
```

================================================================================
mldsa-native
================================================================================

Code from the mldsa-native project is licensed under Apache License 2.0 or MIT or ISC

```
Copyright (c) The mldsa-native project authors.
SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
```

================================================================================
Third-Party Libraries (compiled into libcrypto/libssl)
================================================================================

Fiat Cryptography
-----------------
Synthesizing Correct-by-Construction Code for Cryptographic Primitives.
See third_party/fiat/LICENSE.

```
Copyright (c) 2015-2020 the fiat-crypto authors.
SPDX-License-Identifier: MIT
```

s2n-bignum
----------
Integer arithmetic routines for cryptography.
See third_party/s2n-bignum/s2n-bignum-imported/LICENSE.

```
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
```

Note: ML-KEM/SHA3 code within s2n-bignum is licensed as
Apache-2.0 OR ISC OR MIT (with attribution), sourced from the
mlkem-native project.

Jitter Entropy RNG
-------------------
CPU Jitter Random Number Generator Library.
See third_party/jitterentropy/jitterentropy-library/LICENSE.

The Jitter Entropy library is dual-licensed under a BSD-style license
and the GNU General Public License Version 2. Amazon expressly elects
to distribute the package under the 3-Clause BSD License and NOT under
GNU General Public License Version 2.

```
Copyright (C) 2017 - 2025, Stephan Mueller <smueller@chronox.de>.
SPDX-License-Identifier: BSD-3-Clause
```

Keccak / AES Reference Implementations
---------------------------------------
Public domain (CC0) contributions.
https://creativecommons.org/public-domain/cc0

Code from sources and by authors listed in comments on top of the respective files.


================================================================================
Third-Party Libraries (NOT compiled into libcrypto/libssl)
================================================================================

The following are used for testing and build tooling only. Distributing
code linked against AWS-LC (libcrypto/libssl) does NOT trigger these
license obligations.

Google Test
-----------
See third_party/googletest/LICENSE.

```
Copyright 2008 Google Inc.
SPDX-License-Identifier: BSD-3-Clause
```

Go Standard Library
-------------------
Code in ssl/test/runner/ is derived from the Go standard library.

```
Copyright (c) The Go Authors. All rights reserved.
SPDX-License-Identifier: BSD-3-Clause
```

Wycheproof Test Vectors
------------------------
Project Wycheproof is a community managed repository of test vectors that can be used by cryptography library
developers to test against known attacks, specification inconsistencies, and other various implementation bugs.

See third_party/wycheproof_testvectors/LICENSE.

```
SPDX-License-Identifier: Apache-2.0
```


================================================================================
Full License Texts
================================================================================

Apache License 2.0
------------------
Apache License
Version 2.0, January 2004
http://www.apache.org/licenses/

TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

    1. Definitions.

        "License" shall mean the terms and conditions for use, reproduction, and distribution as defined by Sections 1 through 9 of this document.

        "Licensor" shall mean the copyright owner or entity authorized by the copyright owner that is granting the License.

        "Legal Entity" shall mean the union of the acting entity and all other entities that control, are controlled by, or are under common control with that entity. For the purposes of this definition, "control" means (i) the power, direct or indirect, to cause the direction or management of such entity, whether by contract or otherwise, or (ii) ownership of fifty percent (50%) or more of the outstanding shares, or (iii) beneficial ownership of such entity.

        "You" (or "Your") shall mean an individual or Legal Entity exercising permissions granted by this License.

        "Source" form shall mean the preferred form for making modifications, including but not limited to software source code, documentation source, and configuration files.

        "Object" form shall mean any form resulting from mechanical transformation or translation of a Source form, including but not limited to compiled object code, generated documentation, and conversions to other media types.

        "Work" shall mean the work of authorship, whether in Source or Object form, made available under the License, as indicated by a copyright notice that is included in or attached to the work (an example is provided in the Appendix below).

        "Derivative Works" shall mean any work, whether in Source or Object form, that is based on (or derived from) the Work and for which the editorial revisions, annotations, elaborations, or other modifications represent, as a whole, an original work of authorship. For the purposes of this License, Derivative Works shall not include works that remain separable from, or merely link (or bind by name) to the interfaces of, the Work and Derivative Works thereof.

        "Contribution" shall mean any work of authorship, including the original version of the Work and any modifications or additions to that Work or Derivative Works thereof, that is intentionally submitted to Licensor for inclusion in the Work by the copyright owner or by an individual or Legal Entity authorized to submit on behalf of the copyright owner. For the purposes of this definition, "submitted" means any form of electronic, verbal, or written communication sent to the Licensor or its representatives, including but not limited to communication on electronic mailing lists, source code control systems, and issue tracking systems that are managed by, or on behalf of, the Licensor for the purpose of discussing and improving the Work, but excluding communication that is conspicuously marked or otherwise designated in writing by the copyright owner as "Not a Contribution."

        "Contributor" shall mean Licensor and any individual or Legal Entity on behalf of whom a Contribution has been received by Licensor and subsequently incorporated within the Work.
    2. Grant of Copyright License. Subject to the terms and conditions of this License, each Contributor hereby grants to You a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare Derivative Works of, publicly display, publicly perform, sublicense, and distribute the Work and such Derivative Works in Source or Object form.
    3. Grant of Patent License. Subject to the terms and conditions of this License, each Contributor hereby grants to You a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable (except as stated in this section) patent license to make, have made, use, offer to sell, sell, import, and otherwise transfer the Work, where such license applies only to those patent claims licensable by such Contributor that are necessarily infringed by their Contribution(s) alone or by combination of their Contribution(s) with the Work to which such Contribution(s) was submitted. If You institute patent litigation against any entity (including a cross-claim or counterclaim in a lawsuit) alleging that the Work or a Contribution incorporated within the Work constitutes direct or contributory patent infringement, then any patent licenses granted to You under this License for that Work shall terminate as of the date such litigation is filed.
    4. Redistribution. You may reproduce and distribute copies of the Work or Derivative Works thereof in any medium, with or without modifications, and in Source or Object form, provided that You meet the following conditions:
        (a) You must give any other recipients of the Work or Derivative Works a copy of this License; and
        (b) You must cause any modified files to carry prominent notices stating that You changed the files; and
        (c) You must retain, in the Source form of any Derivative Works that You distribute, all copyright, patent, trademark, and attribution notices from the Source form of the Work, excluding those notices that do not pertain to any part of the Derivative Works; and
        (d) If the Work includes a "NOTICE" text file as part of its distribution, then any Derivative Works that You distribute must include a readable copy of the attribution notices contained within such NOTICE file, excluding those notices that do not pertain to any part of the Derivative Works, in at least one of the following places: within a NOTICE text file distributed as part of the Derivative Works; within the Source form or documentation, if provided along with the Derivative Works; or, within a display generated by the Derivative Works, if and wherever such third-party notices normally appear. The contents of the NOTICE file are for informational purposes only and do not modify the License. You may add Your own attribution notices within Derivative Works that You distribute, alongside or as an addendum to the NOTICE text from the Work, provided that such additional attribution notices cannot be construed as modifying the License.

    You may add Your own copyright statement to Your modifications and may provide additional or different license terms and conditions for use, reproduction, or distribution of Your modifications, or for any such Derivative Works as a whole, provided Your use, reproduction, and distribution of the Work otherwise complies with the conditions stated in this License.
    5. Submission of Contributions. Unless You explicitly state otherwise, any Contribution intentionally submitted for inclusion in the Work by You to the Licensor shall be under the terms and conditions of this License, without any additional terms or conditions. Notwithstanding the above, nothing herein shall supersede or modify the terms of any separate license agreement you may have executed with Licensor regarding such Contributions.
    6. Trademarks. This License does not grant permission to use the trade names, trademarks, service marks, or product names of the Licensor, except as required for reasonable and customary use in describing the origin of the Work and reproducing the content of the NOTICE file.
    7. Disclaimer of Warranty. Unless required by applicable law or agreed to in writing, Licensor provides the Work (and each Contributor provides its Contributions) on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied, including, without limitation, any warranties or conditions of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A PARTICULAR PURPOSE. You are solely responsible for determining the appropriateness of using or redistributing the Work and assume any risks associated with Your exercise of permissions under this License.
    8. Limitation of Liability. In no event and under no legal theory, whether in tort (including negligence), contract, or otherwise, unless required by applicable law (such as deliberate and grossly negligent acts) or agreed to in writing, shall any Contributor be liable to You for damages, including any direct, indirect, special, incidental, or consequential damages of any character arising as a result of this License or out of the use or inability to use the Work (including but not limited to damages for loss of goodwill, work stoppage, computer failure or malfunction, or any and all other commercial damages or losses), even if such Contributor has been advised of the possibility of such damages.
    9. Accepting Warranty or Additional Liability. While redistributing the Work or Derivative Works thereof, You may choose to offer, and charge a fee for, acceptance of support, warranty, indemnity, or other liability obligations and/or rights consistent with this License. However, in accepting such obligations, You may act only on Your own behalf and on Your sole responsibility, not on behalf of any other Contributor, and only if You agree to indemnify, defend, and hold each Contributor harmless for any liability incurred by, or claims asserted against, such Contributor by reason of your accepting any such warranty or additional liability.

END OF TERMS AND CONDITIONS

APPENDIX: How to apply the Apache License to your work.

To apply the Apache License to your work, attach the following boilerplate notice, with the fields enclosed by brackets "[]" replaced with your own identifying information. (Don't include the brackets!) The text should be enclosed in the appropriate comment syntax for the file format. We also recommend that a file or class name and description of purpose be included on the same "printed page" as the copyright notice for easier identification within third-party archives.

Copyright [yyyy] [name of copyright owner]

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

ISC License
-----------
Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted, provided that the
above copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.

MIT License
-----------
Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

BSD 3-Clause License
--------------------
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived
   from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

MIT No Attribution (MIT-0)
--------------------------
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### `rustls-webpki` 0.103.17 — `LICENSE`

```text
Except as otherwise noted, this project is licensed under the following
(ISC-style) terms:

Copyright 2015 Brian Smith.

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHORS DISCLAIM ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

The files under third-party/chromium are licensed as described in
third-party/chromium/LICENSE.
```

---

## 5. Standard License Texts

### Apache License, Version 2.0 (`Apache-2.0`)

```text
Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   Copyright 2026 The SilkGate Contributors

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
```

### MIT License (`MIT`)

```text
MIT License

Copyright (c) Tokio Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### ISC License (`ISC`)

```text
ISC License (ISC)
Copyright (c) 2016, Joseph Birr-Pixton <jpixton@gmail.com>

Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted, provided that the
above copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
THIS SOFTWARE.
```

### BSD 3-Clause License (`BSD-3-Clause`)

```text
Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence. All rights reserved.
Copyright (c) 2016-2024 Isis Agora Lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### BSD 2-Clause License (`BSD-2-Clause`)

```text
Copyright 2019 The Fuchsia Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### Unicode License v3 (`Unicode-3.0`)

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 2020-2024 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.

SPDX-License-Identifier: Unicode-3.0

—

Portions of ICU4X may have been adapted from ICU4C and/or ICU4J.
ICU 1.8.1 to ICU 57.1 © 1995-2016 International Business Machines Corporation and others.
```
