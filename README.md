# cgl
common golang library

- `naion/` is the Go implementation of naion (`naion.go`), with its unit tests and with the Go
  peer of the cross-language test of the CSM protocol (`test/go_peer`). The module name is `naion`.
  The C implementation is `c/naion` of ccl, and the Python implementation is the `naion` module of
  cpl. The cross-language test is `cpl/naion/test/csm_test.py`.
- `identity/` is the Go implementation of base32x and of the ObjectId generator (`identity.go`),
  with its unit tests and with the Go peer of the cross-language test (`test/go_peer`). The module
  name is `identity`, and it has no dependency.
  The C++ implementation is `cpp/utility/identity.hpp` of ccl, and the Python implementation is the
  `identity` module of cpl. The cross-language test is `cpl/identity/test/cross_test.py`.

Each module is built and tested on its own: `go test ./...` in its directory. A project that uses
a module adds it with a `replace` directive and a `require` line, as the projects do with `naion`:

```
replace identity => ../cgl/identity
require identity v0.0.0-00010101000000-000000000000
```
